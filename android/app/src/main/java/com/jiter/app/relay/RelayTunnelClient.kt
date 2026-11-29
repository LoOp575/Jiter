package com.jiter.app.relay

import android.os.Process
import com.jiter.app.config.BackendConfig
import com.jiter.app.engine.BitwiseEwmaEstimator
import com.jiter.app.engine.FecFrame
import com.jiter.app.engine.FecMode
import com.jiter.app.engine.InterleavedXorFecDecoder
import com.jiter.app.engine.InterleavedXorFecEncoder
import com.jiter.app.engine.RouteMetrics
import com.jiter.app.engine.TrafficProfile
import com.jiter.app.network.NetworkMonitor
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class RelayProbeResult(
    val reachable: Boolean,
    val rttMs: Double?,
    val routeMetrics: RouteMetrics?,
    val relayRegion: String?,
    val relayFecRecovered: Long,
    val leg1RttMs: Double? = null,
    val leg2EgressRttMs: Double? = null,
    val recentFailures: Int = 0,
)

data class RelayDataStats(
    val connected: Boolean,
    val encrypted: Boolean,
    val assignedIpv4: String?,
    val region: String?,
    val relayRttMs: Double?,
    val txPackets: Long,
    val rxPackets: Long,
    val fecRecoveredTotal: Long,
    val relayLeg1RttMs: Double? = null,
    val relayLeg2RttMs: Double? = null,
)

/**
 * Stage 4 Protected UDP JITER Relay Client.
 *
 * Security & Concurrency:
 *   - Supports Stage 4 ECDHE P-256 + PSK mutual auth + HKDF-SHA256 + ChaCha20-Poly1305 AEAD
 *     with 16-byte WireHeader bound as AAD and 64-packet Anti-Replay Window
 *   - Uses a single dedicated reader thread to demultiplex incoming UDP datagrams cleanly
 *   - Protects every socket via `VpnService.protect(DatagramSocket)` so tunnel traffic never loops
 */
class RelayTunnelClient(
    private val onDownlinkPacket: (ByteArray) -> Unit,
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val onDownlinkPacketSlice: ((ByteArray, Int, Int) -> Unit)? = null,
) {
    private val secureRandom = SecureRandom()
    private val running = AtomicBoolean(false)
    private val connectedFlag = AtomicBoolean(false)
    private val encryptedFlag = AtomicBoolean(false)

    private val txSeq = AtomicInteger(1)
    private val txPacketsCounter = AtomicLong(0L)
    private val rxPacketsCounter = AtomicLong(0L)
    private val remoteFecRecovered = AtomicLong(0L)

    @Volatile
    private var sessionId: Int = 0

    @Volatile
    private var remoteAddr: InetSocketAddress? = null

    @Volatile
    private var activeHost: String = ""

    @Volatile
    private var activePort: Int = 0

    @Volatile
    private var activePsk: String = ""

    @Volatile
    private var relayRegion: String? = null

    @Volatile
    private var assignedIpv4Internal: String? = null

    @Volatile
    private var acceptedMtuInternal: Int = 1280

    @Volatile
    private var relayCapsInternal: Int = 0

    @Volatile
    private var sessionCipher: SessionCipher? = null

    @Volatile
    private var socket: DatagramSocket? = null

    @Volatile
    private var readerThread: Thread? = null

    private val sendLock = Any()
    private val txFrameBuf = ByteArray(2048)
    private val txDatagram = DatagramPacket(txFrameBuf, 0)
    private val fecLock = Any()
    private var activeUplinkFecMode: FecMode = FecMode.OFF
    private var uplinkFecEncoder: InterleavedXorFecEncoder? = null
    private val downlinkFecDecoder = InterleavedXorFecDecoder(maxTrackedGroups = 96)

    @Volatile
    var lastFailureReason: String? = null
        private set

    private val relayEwmaLock = Any()
    private val relayEwma = BitwiseEwmaEstimator()
    private val relayProbeWindow = ArrayDeque<Boolean>(PROBE_LOSS_WINDOW_SIZE)
    private var consecutiveProbeFailures: Int = 0
    @Volatile
    private var lastLeg1RttMs: Double? = null
    @Volatile
    private var lastLeg2RttMs: Double? = null

    private class PendingHello(val expectEncrypted: Boolean) {
        val latch = CountDownLatch(1)

        @Volatile
        var plainAck: HelloAckPayload? = null

        @Volatile
        var encryptedAck: EncryptedHelloAckPayload? = null
    }

    private class PendingProbe(val txUs: Long, val sentNs: Long) {
        val latch = CountDownLatch(1)

        @Volatile
        var resp: ProbeRespPayload? = null

        @Volatile
        var recvNs: Long = 0L
    }

    @Volatile
    private var pendingHello: PendingHello? = null

    @Volatile
    private var pendingProbe: PendingProbe? = null

    val isConnected: Boolean
        get() = connectedFlag.get() && running.get()

    val isEncrypted: Boolean
        get() = encryptedFlag.get() && sessionCipher != null

    val isNativeAeadActive: Boolean
        get() = isEncrypted && sessionCipher?.isNativeBacked == true

    val assignedIpv4: String?
        get() = assignedIpv4Internal

    val acceptedMtu: Int
        get() = acceptedMtuInternal

    val relayCaps: Int
        get() = relayCapsInternal

    fun matchesConfig(config: BackendConfig): Boolean =
        activeHost == config.relayHost.trim() &&
            activePort == config.relayPort &&
            activePsk == config.relayPsk.trim()

    /**
     * Opens a protected UDP socket to `host:port`, launches the demuxing reader thread,
     * and performs either:
     *   - Stage 4 ECDHE P-256 + PSK mutual auth handshake (when `config.hasRelayPsk()`), or
     *   - Plaintext diagnostic `HELLO_REQ -> HELLO_ACK` (when PSK is blank).
     */
    fun connect(
        config: BackendConfig,
        profile: TrafficProfile,
        socketProtector: (DatagramSocket) -> Boolean,
    ): Boolean {
        disconnect(sendGoodbye = true)
        lastFailureReason = null
        if (!config.hasCustomRelay()) {
            lastFailureReason = "No relay host"
            return false
        }

        val host = config.relayHost.trim()
        val port = config.relayPort.coerceIn(1, 65535)
        val psk = config.relayPsk.trim()
        val useEncryption = psk.isNotEmpty()

        return try {
            val resolved = InetAddress.getByName(host)
            val target = InetSocketAddress(resolved, port)

            val sock = DatagramSocket()
            sock.soTimeout = 250
            try {
                sock.receiveBufferSize = UDP_SOCKET_BUFFER_BYTES
                sock.sendBufferSize = UDP_SOCKET_BUFFER_BYTES
            } catch (_: Exception) {
                // Best-effort OS buffer sizing
            }
            socketProtector(sock)

            var sid = secureRandom.nextInt()
            if (sid == 0) sid = 0x10A7_7701

            sessionId = sid
            remoteAddr = target
            activeHost = host
            activePort = port
            activePsk = psk
            socket = sock
            sessionCipher = null
            encryptedFlag.set(false)
            assignedIpv4Internal = null
            acceptedMtuInternal = 1280
            relayCapsInternal = 0
            txSeq.set(1)
            txPacketsCounter.set(0L)
            rxPacketsCounter.set(0L)
            remoteFecRecovered.set(0L)
            synchronized(relayEwmaLock) {
                relayEwma.reset()
                relayProbeWindow.clear()
                consecutiveProbeFailures = 0
            }
            lastLeg1RttMs = null
            lastLeg2RttMs = null
            synchronized(fecLock) {
                downlinkFecDecoder.reset()
                activeUplinkFecMode = FecMode.OFF
                uplinkFecEncoder = null
            }

            running.set(true)
            startReaderLoop(sock)

            val baseHello = HelloReqPayload(
                profileId = profile.ordinal,
                routingMode = config.routingMode.ordinal,
                fecPolicy = config.fecPolicy.ordinal,
                mtu = 1280,
                linkHintMbpsX10 = 1000,
            )

            if (useEncryption) {
                val pskKey = RelayCrypto.derivePskKey(psk)
                val clientKp = EphemeralP256KeyPair.generate()
                val clientNonce = RelayCrypto.randomNonce16()

                val helloWait = PendingHello(expectEncrypted = true)
                pendingHello = helloWait

                val encPayload = EncryptedHelloReqPayload.buildSigned(
                    base = baseHello,
                    clientPub = clientKp.publicUncompressed,
                    clientNonce = clientNonce,
                    pskKey = pskKey,
                    sessionId = sid,
                )
                val hdr = WireHeader(
                    msgType = RelayProtocol.MSG_HELLO_REQ,
                    trafficTier = RelayProtocol.TIER_GAME,
                    flags = RelayProtocol.FLAG_ENCRYPTED,
                    sessionId = sid,
                    sequence = txSeq.getAndIncrement(),
                    payloadLen = encPayload.size,
                    pacerQ8 = 255,
                    fecMode = 0,
                )
                val helloFrame = hdr.frameBytes(encPayload)

                var gotAck = false
                for (attempt in 1..HELLO_MAX_ATTEMPTS) {
                    sendRawFrame(helloFrame)
                    if (helloWait.latch.await(HELLO_ATTEMPT_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                        gotAck = true
                        break
                    }
                }
                pendingHello = null

                val encAck = helloWait.encryptedAck
                if (!gotAck || encAck == null) {
                    lastFailureReason = "HELLO timeout (${HELLO_MAX_ATTEMPTS}x)"
                    disconnect(sendGoodbye = false)
                    return false
                }

                // Verify server mutual auth MAC in constant time
                val expectedServerTag = RelayCrypto.computeHelloAckTag(
                    pskKey = pskKey,
                    sessionId = sid,
                    clientNonce = clientNonce,
                    bodyBeforeTag = encAck.bodyBeforeTag,
                )
                if (!RelayCrypto.constantTimeEquals(expectedServerTag, encAck.authTag)) {
                    lastFailureReason = "Auth MAC mismatch (PSK)"
                    disconnect(sendGoodbye = false)
                    return false
                }

                val ecdhShared = clientKp.diffieHellman(encAck.serverPub)
                if (ecdhShared == null) {
                    lastFailureReason = "ECDH key exchange failed"
                    disconnect(sendGoodbye = false)
                    return false
                }

                val keys = RelayCrypto.deriveSessionKeys(
                    ecdhShared = ecdhShared,
                    pskKey = pskKey,
                    clientNonce = clientNonce,
                    serverNonce = encAck.serverNonce,
                    sessionId = sid,
                )
                sessionCipher = SessionCipher.forClient(keys)
                encryptedFlag.set(true)
                relayRegion = encAck.base.regionTag
                acceptedMtuInternal = encAck.base.acceptedMtu.coerceIn(576, 1400)
                relayCapsInternal = encAck.base.relayCaps
                assignedIpv4Internal = encAck.assignedIpv4String
                lastFailureReason = null
                connectedFlag.set(true)
                true
            } else {
                val helloWait = PendingHello(expectEncrypted = false)
                pendingHello = helloWait

                val helloPayload = baseHello.pack()
                val hdr = WireHeader(
                    msgType = RelayProtocol.MSG_HELLO_REQ,
                    trafficTier = RelayProtocol.TIER_GAME,
                    flags = 0,
                    sessionId = sid,
                    sequence = txSeq.getAndIncrement(),
                    payloadLen = helloPayload.size,
                    pacerQ8 = 255,
                    fecMode = 0,
                )
                val helloFrame = hdr.frameBytes(helloPayload)

                var gotAck = false
                for (attempt in 1..2) {
                    sendRawFrame(helloFrame)
                    if (helloWait.latch.await(600L, TimeUnit.MILLISECONDS)) {
                        gotAck = true
                        break
                    }
                }
                pendingHello = null

                val ack = helloWait.plainAck
                if (gotAck && ack != null) {
                    relayRegion = ack.regionTag
                    acceptedMtuInternal = ack.acceptedMtu.coerceIn(576, 1400)
                    relayCapsInternal = ack.relayCaps
                    lastFailureReason = null
                    connectedFlag.set(true)
                    true
                } else {
                    lastFailureReason = "Plain HELLO timeout"
                    connectedFlag.set(false)
                    relayRegion = null
                    false
                }
            }
        } catch (e: Exception) {
            lastFailureReason = e.javaClass.simpleName
            disconnect(sendGoodbye = false)
            false
        }
    }

    /**
     * Measures real Relay 2-hop RTT (`Leg 1: client -> VPS` + `Leg 2: VPS -> 1.1.1.1` when
     * reported by Patch 5 `PROBE_RESP`), rolling 25-probe loss + server uplink loss, queue delay,
     * and recovered FEC packets, returning `RouteMetrics` for Formula #1 route selection.
     *
     * Patch 4 tolerance: performs 1 fast UDP retry on first timeout and tolerates isolated
     * single-probe drops via a 25-probe rolling window before declaring the tunnel disconnected.
     */
    fun probeRelay(
        profile: TrafficProfile,
        fecMode: FecMode,
        bgPacerRatio: Double,
    ): RelayProbeResult {
        if (!running.get() || socket == null || remoteAddr == null) {
            return RelayProbeResult(false, null, null, relayRegion, remoteFecRecovered.get())
        }

        val nowMs = clockMs()
        var matchedResp: ProbeRespPayload? = null
        var matchedSentNs = 0L
        var matchedRecvNs = 0L

        for (attempt in 1..PROBE_MAX_ATTEMPTS) {
            val txUs = System.nanoTime() / 1_000L
            val sentNs = System.nanoTime()
            val waiter = PendingProbe(txUs = txUs, sentNs = sentNs)
            pendingProbe = waiter

            val reqPayload = ProbeReqPayload(
                clientTxUs = txUs,
                profileId = profile.ordinal,
            ).pack()

            val frame = buildOutgoingFrame(
                msgType = RelayProtocol.MSG_PROBE_REQ,
                tier = RelayProtocol.TIER_GAME,
                extraFlags = 0,
                pacerQ8 = RelayProtocol.pacerRatioToQ8(bgPacerRatio),
                wireFecMode = RelayProtocol.fecModeToWireByte(fecMode),
                plaintext = reqPayload,
            )

            if (frame == null || !sendRawFrame(frame)) {
                pendingProbe = null
                break
            }

            val gotResp = try {
                waiter.latch.await(PROBE_ATTEMPT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                false
            }
            pendingProbe = null

            val resp = waiter.resp
            if (gotResp && resp != null) {
                matchedResp = resp
                matchedSentNs = waiter.sentNs
                matchedRecvNs = waiter.recvNs
                break
            }
        }

        val resp = matchedResp
        if (resp == null) {
            val (disconnected, recentDrops, degradedMetrics) = synchronized(relayEwmaLock) {
                if (relayProbeWindow.size >= PROBE_LOSS_WINDOW_SIZE) {
                    relayProbeWindow.removeFirst()
                }
                relayProbeWindow.addLast(false)
                consecutiveProbeFailures += 1
                val clientLossPct = NetworkMonitor.computeWindowLossPct(
                    relayProbeWindow,
                    PROBE_LOSS_WINDOW_SIZE,
                )
                val drops = NetworkMonitor.countRecentFailures(
                    relayProbeWindow,
                    NetworkMonitor.RECENT_FAILURE_WINDOW,
                )
                val hardDown = consecutiveProbeFailures >= CONSECUTIVE_PROBE_FAILS_TO_DISCONNECT
                val fallbackMetrics = if (!hardDown && relayEwma.isInitialized) {
                    RouteMetrics(
                        srttMs = relayEwma.srttMs ?: 500.0,
                        jitterMs = relayEwma.jitterMs ?: 0.0,
                        lossPct = clientLossPct,
                        bufferbloatMs = relayEwma.bufferbloatMs ?: 0.0,
                    )
                } else {
                    null
                }
                Triple(hardDown, drops, fallbackMetrics)
            }
            if (disconnected) {
                connectedFlag.set(false)
            }
            return RelayProbeResult(
                reachable = !disconnected,
                rttMs = degradedMetrics?.srttMs,
                routeMetrics = degradedMetrics,
                relayRegion = relayRegion,
                relayFecRecovered = remoteFecRecovered.get(),
                leg1RttMs = lastLeg1RttMs,
                leg2EgressRttMs = lastLeg2RttMs,
                recentFailures = recentDrops,
            )
        }

        connectedFlag.set(true)
        val leg1Ms = ((matchedRecvNs - matchedSentNs).coerceAtLeast(100_000L)) / 1_000_000.0
        val leg2Ms = if (resp.relayEgressRttUs > 0L) resp.relayEgressRttMs else 0.0
        val total2HopRttMs = leg1Ms + leg2Ms
        lastLeg1RttMs = leg1Ms
        lastLeg2RttMs = if (leg2Ms > 0.0) leg2Ms else null
        remoteFecRecovered.set(resp.relayFecRecovered)

        val (metrics, recentDrops) = synchronized(relayEwmaLock) {
            if (relayProbeWindow.size >= PROBE_LOSS_WINDOW_SIZE) {
                relayProbeWindow.removeFirst()
            }
            relayProbeWindow.addLast(true)
            consecutiveProbeFailures = 0
            val clientLossPct = NetworkMonitor.computeWindowLossPct(
                relayProbeWindow,
                PROBE_LOSS_WINDOW_SIZE,
            )
            val drops = NetworkMonitor.countRecentFailures(
                relayProbeWindow,
                NetworkMonitor.RECENT_FAILURE_WINDOW,
            )
            relayEwma.update(total2HopRttMs, nowMs)
            val srtt = relayEwma.srttMs ?: total2HopRttMs
            val jitter = relayEwma.jitterMs ?: 0.0
            val bloat = maxOf(relayEwma.bufferbloatMs ?: 0.0, resp.relayQueueMs)
            val combinedLoss = maxOf(clientLossPct, resp.relayRxLossPct)
            RouteMetrics(
                srttMs = srtt,
                jitterMs = jitter,
                lossPct = combinedLoss,
                bufferbloatMs = bloat,
            ) to drops
        }

        return RelayProbeResult(
            reachable = true,
            rttMs = total2HopRttMs,
            routeMetrics = metrics,
            relayRegion = relayRegion,
            relayFecRecovered = resp.relayFecRecovered,
            leg1RttMs = leg1Ms,
            leg2EgressRttMs = if (leg2Ms > 0.0) leg2Ms else null,
            recentFailures = recentDrops,
        )
    }

    /**
     * Synchronizes active profile, pacer ratio, FEC mode, and estimated bandwidth
     * to the Relay Edge for two-sided downstream anti-bufferbloat actuation.
     */
    fun syncPolicy(
        profile: TrafficProfile,
        fecMode: FecMode,
        bgPacerRatio: Double,
        estimatedLinkMbps: Double?,
    ) {
        if (!isConnected) return
        val linkX10 = ((estimatedLinkMbps ?: 25.0).coerceIn(1.0, 5000.0) * 10.0).toInt()
        val payload = PolicySyncPayload(
            profileId = profile.ordinal,
            fecMode = RelayProtocol.fecModeToWireByte(fecMode),
            pacerQ8 = RelayProtocol.pacerRatioToQ8(bgPacerRatio),
            linkMbpsX10 = linkX10,
        ).pack()
        val frame = buildOutgoingFrame(
            msgType = RelayProtocol.MSG_POLICY_SYNC,
            tier = RelayProtocol.TIER_GAME,
            extraFlags = 0,
            pacerQ8 = RelayProtocol.pacerRatioToQ8(bgPacerRatio),
            wireFecMode = RelayProtocol.fecModeToWireByte(fecMode),
            plaintext = payload,
        ) ?: return
        sendRawFrame(frame)
    }

    /**
     * Transmits one prioritized TUN IPv4 packet to the Relay.
     * Applies GF(2) XOR Parity FEC automatically on `TIER_GAME` packets when `fecMode != OFF`,
     * and ChaCha20-Poly1305 AEAD encryption whenever a PSK session cipher is active.
     */
    fun sendDataPacket(
        trafficTier: Int,
        rawIpv4: ByteArray,
        length: Int,
        fecMode: FecMode,
        bgPacerRatio: Double,
    ): Boolean {
        val maxPlain = if (sessionCipher != null) {
            RelayProtocol.MAX_PAYLOAD_BYTES - RelayCrypto.AEAD_TAG_BYTES
        } else {
            RelayProtocol.MAX_PAYLOAD_BYTES
        }
        if (!isConnected || length <= 0 || length > maxPlain) {
            return false
        }
        val pacerQ8 = RelayProtocol.pacerRatioToQ8(bgPacerRatio)
        val wireFecMode = RelayProtocol.fecModeToWireByte(fecMode)

        if (trafficTier == RelayProtocol.TIER_GAME &&
            fecMode != FecMode.OFF &&
            isFecEligibleGamePacket(rawIpv4, length)
        ) {
            val frames: List<FecFrame> = synchronized(fecLock) {
                if (activeUplinkFecMode != fecMode || uplinkFecEncoder == null) {
                    activeUplinkFecMode = fecMode
                    uplinkFecEncoder = when (fecMode) {
                        FecMode.XOR_K2_INTERLEAVED -> InterleavedXorFecEncoder(blockK = 2, stride = 1)
                        FecMode.XOR_K4_INTERLEAVED -> InterleavedXorFecEncoder(blockK = 4, stride = 2)
                        FecMode.DUPLICATE -> InterleavedXorFecEncoder(blockK = 1, stride = 1)
                        FecMode.OFF -> null
                    }
                }
                val enc = uplinkFecEncoder
                if (enc != null) enc.encodePacket(rawIpv4.copyOf(length)) else emptyList()
            }
            if (frames.isNotEmpty()) {
                var allSent = true
                for (fr in frames) {
                    val fecWire = fr.toWireBytes()
                    if (fecWire.size > maxPlain) continue
                    val ok = sendFramedPacket(
                        msgType = RelayProtocol.MSG_DATA_FEC,
                        tier = trafficTier,
                        extraFlags = if (fr.isParity) RelayProtocol.FLAG_FEC_PARITY else 0,
                        pacerQ8 = pacerQ8,
                        wireFecMode = wireFecMode,
                        plaintext = fecWire,
                        plainLen = fecWire.size,
                    )
                    if (!ok) {
                        allSent = false
                    }
                }
                if (allSent) txPacketsCounter.incrementAndGet()
                return allSent
            }
        }

        val ok = sendFramedPacket(
            msgType = RelayProtocol.MSG_DATA_PLAIN,
            tier = trafficTier,
            extraFlags = 0,
            pacerQ8 = pacerQ8,
            wireFecMode = wireFecMode,
            plaintext = rawIpv4,
            plainLen = length,
        )
        if (ok) txPacketsCounter.incrementAndGet()
        return ok
    }

    fun stats(): RelayDataStats {
        val localRecovered = synchronized(fecLock) { downlinkFecDecoder.recoveredCount.toLong() }
        val srtt = synchronized(relayEwmaLock) { relayEwma.srttMs }
        return RelayDataStats(
            connected = isConnected,
            encrypted = isEncrypted,
            assignedIpv4 = assignedIpv4Internal,
            region = relayRegion,
            relayRttMs = srtt,
            txPackets = txPacketsCounter.get(),
            rxPackets = rxPacketsCounter.get(),
            fecRecoveredTotal = localRecovered + remoteFecRecovered.get(),
            relayLeg1RttMs = lastLeg1RttMs,
            relayLeg2RttMs = lastLeg2RttMs,
        )
    }

    fun disconnect(sendGoodbye: Boolean = true) {
        if (sendGoodbye && running.get() && sessionId != 0) {
            sendFramedPacket(
                msgType = RelayProtocol.MSG_CONTROL,
                tier = RelayProtocol.TIER_GAME,
                extraFlags = RelayProtocol.FLAG_GOODBYE,
                pacerQ8 = 255,
                wireFecMode = 0,
                plaintext = ByteArray(0),
                plainLen = 0,
            )
        }

        running.set(false)
        connectedFlag.set(false)
        encryptedFlag.set(false)
        pendingHello?.latch?.countDown()
        pendingProbe?.latch?.countDown()
        pendingHello = null
        pendingProbe = null

        val sock = socket
        socket = null
        try {
            sock?.close()
        } catch (_: Exception) {
            // Ignore close error
        }

        val t = readerThread
        readerThread = null
        if (t != null && t !== Thread.currentThread()) {
            try {
                t.join(350L)
            } catch (_: InterruptedException) {
                // Ignore interrupt
            }
        }

        // Release native Rust ChaCha20-Poly1305 handle strictly after reader loop exits
        val oldCipher = sessionCipher
        sessionCipher = null
        oldCipher?.close()

        remoteAddr = null
        activeHost = ""
        activePort = 0
        activePsk = ""
        relayRegion = null
        assignedIpv4Internal = null
        relayCapsInternal = 0
        sessionId = 0
        lastLeg1RttMs = null
        lastLeg2RttMs = null
        synchronized(relayEwmaLock) {
            relayEwma.reset()
            relayProbeWindow.clear()
            consecutiveProbeFailures = 0
        }
    }

    /**
     * Zero-allocation hot-path packet framer + AEAD encryptor + UDP transmitter.
     * Packs the 16-byte WireHeader into `txFrameBuf[0..15]`, encrypts plaintext directly into
     * `txFrameBuf[16..]` via native Rust ChaCha20-Poly1305 (or cached JCA fallback), and sends
     * using the pre-allocated `txDatagram` under `sendLock`.
     */
    private fun sendFramedPacket(
        msgType: Int,
        tier: Int,
        extraFlags: Int,
        pacerQ8: Int,
        wireFecMode: Int,
        plaintext: ByteArray,
        plainLen: Int,
    ): Boolean {
        val sock = socket ?: return false
        val target = remoteAddr ?: return false
        val sid = sessionId
        val seq = txSeq.getAndIncrement()
        val cipher = sessionCipher

        return try {
            synchronized(sendLock) {
                val frameLen: Int
                if (cipher != null) {
                    val ctLen = plainLen + RelayCrypto.AEAD_TAG_BYTES
                    if (ctLen > RelayProtocol.MAX_PAYLOAD_BYTES) return false
                    RelayProtocol.packHeaderInto(
                        out = txFrameBuf,
                        off = 0,
                        msgType = msgType,
                        trafficTier = tier,
                        flags = extraFlags or RelayProtocol.FLAG_ENCRYPTED,
                        sessionId = sid,
                        sequence = seq,
                        payloadLen = ctLen,
                        pacerQ8 = pacerQ8,
                        fecMode = wireFecMode,
                    )
                    val written = cipher.encryptInto(
                        sessionId = sid,
                        sequence = seq,
                        aadBuf = txFrameBuf,
                        aadOff = 0,
                        aadLen = RelayProtocol.WIRE_HEADER_BYTES,
                        plaintext = plaintext,
                        plainOff = 0,
                        plainLen = plainLen,
                        outBuf = txFrameBuf,
                        outOff = RelayProtocol.WIRE_HEADER_BYTES,
                    )
                    if (written <= 0) return false
                    frameLen = RelayProtocol.WIRE_HEADER_BYTES + written
                } else {
                    if (plainLen > RelayProtocol.MAX_PAYLOAD_BYTES) return false
                    RelayProtocol.packHeaderInto(
                        out = txFrameBuf,
                        off = 0,
                        msgType = msgType,
                        trafficTier = tier,
                        flags = extraFlags and RelayProtocol.FLAG_ENCRYPTED.inv(),
                        sessionId = sid,
                        sequence = seq,
                        payloadLen = plainLen,
                        pacerQ8 = pacerQ8,
                        fecMode = wireFecMode,
                    )
                    if (plainLen > 0) {
                        System.arraycopy(plaintext, 0, txFrameBuf, RelayProtocol.WIRE_HEADER_BYTES, plainLen)
                    }
                    frameLen = RelayProtocol.WIRE_HEADER_BYTES + plainLen
                }
                txDatagram.socketAddress = target
                txDatagram.setData(txFrameBuf, 0, frameLen)
                sock.send(txDatagram)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun buildOutgoingFrame(
        msgType: Int,
        tier: Int,
        extraFlags: Int,
        pacerQ8: Int,
        wireFecMode: Int,
        plaintext: ByteArray,
        plainLen: Int = plaintext.size,
    ): ByteArray? {
        val seq = txSeq.getAndIncrement()
        val cipher = sessionCipher
        return if (cipher != null) {
            val ctLen = plainLen + RelayCrypto.AEAD_TAG_BYTES
            if (ctLen > RelayProtocol.MAX_PAYLOAD_BYTES) return null
            val hdr = WireHeader(
                msgType = msgType,
                trafficTier = tier,
                flags = extraFlags or RelayProtocol.FLAG_ENCRYPTED,
                sessionId = sessionId,
                sequence = seq,
                payloadLen = ctLen,
                pacerQ8 = pacerQ8,
                fecMode = wireFecMode,
            )
            val aad = hdr.pack()
            val ct = cipher.encrypt(sessionId, seq, aad, plaintext, plainLen) ?: return null
            val out = ByteArray(RelayProtocol.WIRE_HEADER_BYTES + ct.size)
            System.arraycopy(aad, 0, out, 0, RelayProtocol.WIRE_HEADER_BYTES)
            System.arraycopy(ct, 0, out, RelayProtocol.WIRE_HEADER_BYTES, ct.size)
            out
        } else {
            if (plainLen > RelayProtocol.MAX_PAYLOAD_BYTES) return null
            val hdr = WireHeader(
                msgType = msgType,
                trafficTier = tier,
                flags = extraFlags and RelayProtocol.FLAG_ENCRYPTED.inv(),
                sessionId = sessionId,
                sequence = seq,
                payloadLen = plainLen,
                pacerQ8 = pacerQ8,
                fecMode = wireFecMode,
            )
            hdr.frameBytes(plaintext, plainLen)
        }
    }

    private fun sendRawFrame(bytes: ByteArray): Boolean {
        val sock = socket ?: return false
        val target = remoteAddr ?: return false
        return try {
            synchronized(sendLock) {
                val pkt = DatagramPacket(bytes, bytes.size, target)
                sock.send(pkt)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun startReaderLoop(sock: DatagramSocket) {
        val thread = Thread({
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_DISPLAY)
            } catch (_: Throwable) {
                // Best-effort priority boost (no-op in JVM unit tests)
            }
            val buf = ByteArray(2048)
            val rxPlainBuf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            while (running.get() && !sock.isClosed) {
                try {
                    pkt.length = buf.size
                    sock.receive(pkt)
                    val len = pkt.length
                    if (len < RelayProtocol.WIRE_HEADER_BYTES) continue
                    handleIncomingDatagram(buf, len, rxPlainBuf)
                } catch (_: SocketTimeoutException) {
                    // Normal periodic wakeup to check `running`
                } catch (_: Exception) {
                    if (!running.get() || sock.isClosed) break
                }
            }
        }, "jiter-relay-rx").apply {
            isDaemon = true
            priority = (Thread.MAX_PRIORITY - 1).coerceIn(Thread.NORM_PRIORITY, Thread.MAX_PRIORITY)
            start()
        }
        readerThread = thread
    }

    private fun handleIncomingDatagram(buf: ByteArray, len: Int, rxPlainBuf: ByteArray) {
        // Inline zero-allocation WireHeader parse (avoids allocating WireHeader + AAD ByteArray per packet)
        if (buf[0] != RelayProtocol.MAGIC_0 || buf[1] != RelayProtocol.MAGIC_1) return
        val verMsg = buf[2].toInt() and 0xFF
        val version = (verMsg ushr 4) and 0x0F
        if (version != RelayProtocol.WIRE_VERSION) return
        val msgType = verMsg and 0x0F
        if (msgType !in RelayProtocol.MSG_PROBE_REQ..RelayProtocol.MSG_CONTROL) return

        val flags = buf[3].toInt() and 0x3F
        val sid = RelayProtocol.getU32(buf, 4)
        if (sid != sessionId) return
        val seq = RelayProtocol.getU32(buf, 8)
        val payloadLen = RelayProtocol.getU16(buf, 12)
        if (payloadLen > RelayProtocol.MAX_PAYLOAD_BYTES) return
        val payloadEnd = RelayProtocol.WIRE_HEADER_BYTES + payloadLen
        if (len < payloadEnd) return

        val isEncFrame = (flags and RelayProtocol.FLAG_ENCRYPTED) != 0

        if (msgType == RelayProtocol.MSG_HELLO_ACK) {
            val waiter = pendingHello ?: return
            if (waiter.expectEncrypted) {
                if (!isEncFrame) return
                val encAck = EncryptedHelloAckPayload.unpack(
                    buf,
                    RelayProtocol.WIRE_HEADER_BYTES,
                    payloadLen,
                )
                if (encAck != null) {
                    waiter.encryptedAck = encAck
                    waiter.latch.countDown()
                }
            } else {
                if (isEncFrame) return
                val plainAck = HelloAckPayload.unpack(
                    buf,
                    RelayProtocol.WIRE_HEADER_BYTES,
                    payloadLen,
                )
                if (plainAck != null) {
                    waiter.plainAck = plainAck
                    waiter.latch.countDown()
                }
            }
            return
        }

        // Zero-allocation decrypt + 2048-packet Anti-Replay Window check directly into rxPlainBuf
        val cipher = sessionCipher
        val plainBytes: ByteArray
        val plainOff: Int
        val plainLen: Int
        if (cipher != null) {
            if (!isEncFrame) return
            val decryptedLen = cipher.decryptIntoAndCheckReplay(
                sessionId = sid,
                sequence = seq,
                aadBuf = buf,
                aadOff = 0,
                aadLen = RelayProtocol.WIRE_HEADER_BYTES,
                ciphertext = buf,
                ctOff = RelayProtocol.WIRE_HEADER_BYTES,
                ctLen = payloadLen,
                outBuf = rxPlainBuf,
                outOff = 0,
            )
            if (decryptedLen < 0) return
            plainBytes = rxPlainBuf
            plainOff = 0
            plainLen = decryptedLen
        } else {
            if (isEncFrame) return
            plainBytes = buf
            plainOff = RelayProtocol.WIRE_HEADER_BYTES
            plainLen = payloadLen
        }

        when (msgType) {
            RelayProtocol.MSG_PROBE_RESP -> {
                val resp = ProbeRespPayload.unpack(plainBytes, plainOff, plainLen)
                if (resp != null) {
                    pendingProbe?.let { waiter ->
                        if (waiter.txUs == resp.echoTxUs) {
                            waiter.recvNs = System.nanoTime()
                            waiter.resp = resp
                            waiter.latch.countDown()
                        }
                    }
                }
            }
            RelayProtocol.MSG_DATA_PLAIN -> {
                if (plainLen > 0) {
                    rxPacketsCounter.incrementAndGet()
                    val sliceCb = onDownlinkPacketSlice
                    if (sliceCb != null) {
                        sliceCb.invoke(plainBytes, plainOff, plainLen)
                    } else {
                        onDownlinkPacket(plainBytes.copyOfRange(plainOff, plainOff + plainLen))
                    }
                }
            }
            RelayProtocol.MSG_DATA_FEC -> {
                if (plainLen >= FecFrame.HEADER_SIZE) {
                    val wireFec = plainBytes.copyOfRange(plainOff, plainOff + plainLen)
                    val delivered = try {
                        val fecFrame = FecFrame.fromWireBytes(wireFec)
                        synchronized(fecLock) {
                            downlinkFecDecoder.receive(fecFrame)
                        }
                    } catch (_: Exception) {
                        emptyList()
                    }
                    val sliceCb = onDownlinkPacketSlice
                    for (pkt in delivered) {
                        rxPacketsCounter.incrementAndGet()
                        if (sliceCb != null) {
                            sliceCb.invoke(pkt.payload, 0, pkt.payload.size)
                        } else {
                            onDownlinkPacket(pkt.payload)
                        }
                    }
                }
            }
        }
    }

    companion object {
        private const val UDP_SOCKET_BUFFER_BYTES = 2 * 1024 * 1024
        private const val HELLO_MAX_ATTEMPTS = 3
        private const val HELLO_ATTEMPT_TIMEOUT_MS = 650L
        private const val PROBE_MAX_ATTEMPTS = 2
        private const val PROBE_ATTEMPT_TIMEOUT_MS = 500L
        private const val PROBE_LOSS_WINDOW_SIZE = NetworkMonitor.LOSS_WINDOW_SIZE
        private const val CONSECUTIVE_PROBE_FAILS_TO_DISCONNECT = 3

        /**
         * Returns `false` for IPv4 TCP segments (including small TCP ACKs) and IPv4 DNS (UDP/53)
         * so reliable TCP traffic keeps `TIER_GAME` VIP queue priority without wasting 2x UDP
         * bandwidth & CPU on redundant XOR FEC parity during bulk downloads/Speedtests.
         * Real UDP game packets and non-IPv4 diagnostic payloads remain FEC-eligible (`true`).
         */
        internal fun isFecEligibleGamePacket(rawIpv4: ByteArray, length: Int): Boolean {
            if (length < 20 || length > rawIpv4.size) return true
            val version = (rawIpv4[0].toInt() ushr 4) and 0x0F
            if (version != 4) return true
            val ihl = (rawIpv4[0].toInt() and 0x0F) * 4
            if (ihl < 20 || ihl > length) return true
            val totalLen = ((rawIpv4[2].toInt() and 0xFF) shl 8) or (rawIpv4[3].toInt() and 0xFF)
            if (totalLen < ihl || totalLen > length) return true
            val proto = rawIpv4[9].toInt() and 0xFF
            if (proto == 6) return false
            if (proto == 17 && ihl + 4 <= totalLen) {
                val srcPort = ((rawIpv4[ihl].toInt() and 0xFF) shl 8) or (rawIpv4[ihl + 1].toInt() and 0xFF)
                val dstPort = ((rawIpv4[ihl + 2].toInt() and 0xFF) shl 8) or (rawIpv4[ihl + 3].toInt() and 0xFF)
                if (srcPort == 53 || dstPort == 53) return false
            }
            return true
        }
    }
}
