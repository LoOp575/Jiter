package com.jiter.app.engine

import android.content.pm.ApplicationInfo
import com.jiter.app.bridge.KotlinEngineAdapter
import com.jiter.app.bridge.NativeEngineBridge
import com.jiter.app.config.AppLanguage
import com.jiter.app.config.BackendConfig
import com.jiter.app.config.FailurePolicy
import com.jiter.app.config.LanguageManager
import com.jiter.app.config.RoutingMode
import com.jiter.app.config.TunnelScope
import com.jiter.app.context.AppContextDetector
import com.jiter.app.context.AutoProfileAssessment
import com.jiter.app.context.DetectedContext
import com.jiter.app.context.FlowClassification
import com.jiter.app.context.FlowTupleCache
import com.jiter.app.context.FlowTupleKey
import com.jiter.app.context.TrafficAutoProfileDetector
import com.jiter.app.context.UidFlowClassifier
import com.jiter.app.local.Ipv4PacketCodec
import com.jiter.app.local.LocalTrafficShaper
import com.jiter.app.network.NetworkMonitor
import com.jiter.app.vpn.JiterVpnService
import com.jiter.app.relay.ControlPlaneClient
import com.jiter.app.relay.EncryptedHelloAckPayload
import com.jiter.app.relay.EncryptedHelloReqPayload
import com.jiter.app.relay.EphemeralP256KeyPair
import com.jiter.app.relay.HelloAckPayload
import com.jiter.app.relay.HelloReqPayload
import com.jiter.app.relay.ProbeRespPayload
import com.jiter.app.relay.RelayCrypto
import com.jiter.app.relay.RelayProtocol
import com.jiter.app.relay.RelayTunnelClient
import com.jiter.app.relay.ReplayWindow
import com.jiter.app.relay.SessionCipher
import com.jiter.app.relay.WireHeader
import java.io.BufferedReader
import java.io.InputStreamReader
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs

class JiterEngineTest {

    // ------------------------------------------------------------------------
    // Formula #2: Scaled Bitwise EWMA / Jacobson's Algorithm (RFC 6298)
    // ------------------------------------------------------------------------

    @Test
    fun ewmaRejectsInvalidAndOutOfOrderSamples() {
        val est = BitwiseEwmaEstimator()
        assertFalse(est.update(0.0, 1_000L))
        assertFalse(est.update(-5.0, 1_000L))
        assertFalse(est.update(Double.NaN, 1_000L))
        assertFalse(est.update(Double.POSITIVE_INFINITY, 1_000L))
        assertFalse(est.update(40_000.0, 1_000L))
        assertFalse(est.isInitialized)
        assertNull(est.srttMs)

        assertTrue(est.update(20.0, 2_000L))
        assertFalse(est.update(22.0, 1_500L)) // out-of-order timestamp
        assertEquals(1, est.sampleCount)
    }

    @Test
    fun ewmaScaledBitwiseMatchesRfc6298FloatWithoutTruncation() {
        val samples = doubleArrayOf(30.0, 32.0, 29.0, 31.0, 30.0, 120.0, 31.0, 29.0, 30.0)
        val est = BitwiseEwmaEstimator()
        var srttF = samples[0]
        var varF = samples[0] / 2.0

        samples.forEachIndexed { idx, rtt ->
            assertTrue(est.update(rtt, idx * 1_000L))
            if (idx > 0) {
                val err = rtt - srttF
                varF = 0.75 * varF + 0.25 * abs(err)
                srttF = 0.875 * srttF + 0.125 * rtt
            }
        }

        val srtt = requireNotNull(est.srttMs)
        val jitter = requireNotNull(est.jitterMs)
        val bloat = requireNotNull(est.bufferbloatMs)
        assertTrue("SRTT drift too high: $srtt vs $srttF", abs(srtt - srttF) < 0.05)
        assertTrue("Jitter drift too high: $jitter vs $varF", abs(jitter - varF) < 0.05)
        assertTrue("Expected positive bufferbloat after 120ms spike", bloat > 0.0)
    }

    @Test
    fun ewmaDetectsStaleSamples() {
        val est = BitwiseEwmaEstimator()
        assertTrue(est.isStale(1_000L))
        est.update(15.0, 1_000L)
        assertFalse(est.isStale(5_000L, maxAgeMs = 10_000L))
        assertTrue(est.isStale(12_000L, maxAgeMs = 10_000L))
    }

    // ------------------------------------------------------------------------
    // Formula #1: Linear Cost Function + Hard Veto Guardrails + Hysteresis
    // ------------------------------------------------------------------------

    @Test
    fun allProfileWeightsSumToOne() {
        for (profile in TrafficProfile.entries) {
            val w = profile.weights
            val total = w.wRtt + w.wJitter + w.wLoss + w.wBloat + w.wBw
            assertEquals("Weights for $profile must sum to 1.0", 1.0, total, 1e-6)
        }
    }

    @Test
    fun gameHardVetoPreventsLossCompensationTrap() {
        val res = LinearCostScorer.evaluate(
            srttMs = 20.0,
            jitterMs = 2.0,
            lossPct = 10.0,
            bufferbloatMs = 0.0,
            bandwidthMbps = 40.0,
            profile = TrafficProfile.GAME,
        )
        assertTrue(res.vetoReasons.contains("VETO_GAME_CRITICAL_LOSS"))
        assertTrue("Expected Q <= 45.0, got ${res.scoreQ}", res.scoreQ <= 45.0)
    }

    @Test
    fun missingBandwidthReducesConfidenceInsteadOfZeroingThroughput() {
        val res = LinearCostScorer.evaluate(
            srttMs = 15.0,
            jitterMs = 2.0,
            lossPct = 0.0,
            bufferbloatMs = 2.0,
            bandwidthMbps = null,
            profile = TrafficProfile.DOWNLOAD,
            sampleCount = 20,
        )
        assertEquals(0.0, res.componentW, 1e-6)
        assertTrue(res.confidence < 1.0)
    }

    @Test
    fun colorStateMachineEnforcesHysteresisAndStaleUnknown() {
        val cm = ColorStateMachine(minDwellMs = 2_000L, ewmaAlpha = 1.0)
        assertEquals(QualityState.GREEN, cm.update(90.0, nowMs = 0L))
        // Mild drop to 76 stays GREEN (needs < 75 to leave GREEN)
        assertEquals(QualityState.GREEN, cm.update(76.0, nowMs = 3_000L))
        // Drop to 70 after dwell -> YELLOW
        assertEquals(QualityState.YELLOW, cm.update(70.0, nowMs = 3_500L))
        // Recovery to 79 stays YELLOW (needs >= 82 to re-enter GREEN)
        assertEquals(QualityState.YELLOW, cm.update(79.0, nowMs = 6_000L))
        // Recovery to 84 after dwell -> GREEN
        assertEquals(QualityState.GREEN, cm.update(84.0, nowMs = 6_500L))
        // Stale -> UNKNOWN immediately
        assertEquals(QualityState.UNKNOWN, cm.update(null, nowMs = 7_000L, isStale = true))
    }

    // ------------------------------------------------------------------------
    // Formula #3: Bitwise XOR Parity FEC (GF(2)) + Interleaved Stride + Framing
    // ------------------------------------------------------------------------

    @Test
    fun xorFecRecoversVariableLengthPayloadsBitExact() {
        val enc = InterleavedXorFecEncoder(blockK = 4, stride = 1)
        val payloads = listOf(
            "A".toByteArray(),
            "short_pkt".toByteArray(),
            ("LONG_GAME_STATE_UPDATE:" + (0 until 100).joinToString(",")).toByteArray(),
            ByteArray(0), // empty payload edge case
        )

        val frames = mutableListOf<FecFrame>()
        for (p in payloads) {
            frames.addAll(enc.encodePacket(p))
        }
        assertEquals(5, frames.size) // 4 data + 1 parity

        // Verify wire serialization round-trip on all frames
        val roundTripped = frames.map { FecFrame.fromWireBytes(it.toWireBytes()) }
        assertEquals(frames, roundTripped)

        // Drop each data slot independently and prove 100% bit-exact recovery
        for (dropIdx in 0 until 4) {
            val dec = InterleavedXorFecDecoder()
            val got = mutableMapOf<Int, ByteArray>()
            roundTripped.forEachIndexed { idx, frame ->
                if (idx != dropIdx) {
                    for (pkt in dec.receive(frame)) {
                        got[pkt.slotIndex] = pkt.payload
                    }
                }
            }
            assertEquals(1, dec.recoveredCount)
            assertEquals(4, got.size)
            for (slot in 0 until 4) {
                assertArrayEquals(payloads[slot], got[slot])
            }
        }
    }

    @Test
    fun interleavedStrideRecoversConsecutiveBurstLoss() {
        val enc = InterleavedXorFecEncoder(blockK = 4, stride = 4)
        val dec = InterleavedXorFecDecoder()
        val sent = (0 until 16).map { String.format(Locale.US, "burst_test_%02d", it).toByteArray() }
        val wire = mutableListOf<FecFrame>()
        for (p in sent) {
            wire.addAll(enc.encodePacket(p))
        }
        assertEquals(20, wire.size) // 16 data + 4 parity

        // Drop 4 consecutive wire packets (indices 4, 5, 6, 7) -> 100% recoverable!
        val dropSet = setOf(4, 5, 6, 7)
        val recoveredStrings = mutableSetOf<String>()
        wire.forEachIndexed { idx, frame ->
            if (idx !in dropSet) {
                for (pkt in dec.receive(frame)) {
                    recoveredStrings.add(String(pkt.payload))
                }
            }
        }

        assertEquals(4, dec.recoveredCount)
        assertEquals(sent.map { String(it) }.toSet(), recoveredStrings)
    }

    @Test
    fun twoDropsInSameGroupAreNotFalselyRecovered() {
        val enc = InterleavedXorFecEncoder(blockK = 4, stride = 1)
        val dec = InterleavedXorFecDecoder()
        val frames = mutableListOf<FecFrame>()
        for (i in 0 until 4) {
            frames.addAll(enc.encodePacket("pkt$i".toByteArray()))
        }

        val delivered = mutableListOf<RecoveredPacket>()
        frames.forEachIndexed { idx, frame ->
            if (idx != 0 && idx != 1) {
                delivered.addAll(dec.receive(frame))
            }
        }
        assertEquals(0, dec.recoveredCount)
        assertEquals(2, delivered.size)
    }

    // ------------------------------------------------------------------------
    // Closed-Loop Adaptive Controller
    // ------------------------------------------------------------------------

    @Test
    fun adaptiveControllerCoordinatesFecPacerAndRouteHysteresis() {
        val ewma = BitwiseEwmaEstimator()
        doubleArrayOf(60.0, 115.0, 130.0, 125.0, 140.0, 135.0).forEachIndexed { i, rtt ->
            ewma.update(rtt, i * 500L)
        }

        val ctrl = AdaptiveController(routeHysteresisPts = 10.0, routeCooldownMs = 2_000L)
        val dec = ctrl.step(
            nowMs = 3_000L,
            profile = TrafficProfile.GAME,
            ewma = ewma,
            lossPct = 3.0,
            bandwidthMbps = 20.0,
            alternateRouteMetrics = RouteMetrics(18.0, 2.0, 0.2, 2.0),
        )
        assertEquals(FecMode.XOR_K4_INTERLEAVED, dec.fecMode)
        assertTrue(dec.bgPacerRatio < 1.0)
        assertEquals(RouteChoice.RELAY, dec.selectedRoute)
        assertTrue(dec.reasonCodes.contains("ROUTE_SWITCH_TO_RELAY"))

        // Within cooldown: must NOT flap back
        val duringCooldown = ctrl.step(
            nowMs = 4_000L,
            profile = TrafficProfile.GAME,
            ewma = ewma,
            lossPct = 3.0,
            bandwidthMbps = 20.0,
            alternateRouteMetrics = RouteMetrics(10.0, 1.0, 0.0, 0.0),
        )
        assertEquals(RouteChoice.RELAY, duringCooldown.selectedRoute)

        // After cooldown: switch back if alternate beats active by hysteresis margin
        val afterCooldown = ctrl.step(
            nowMs = 5_500L,
            profile = TrafficProfile.GAME,
            ewma = ewma,
            lossPct = 3.0,
            bandwidthMbps = 20.0,
            alternateRouteMetrics = RouteMetrics(10.0, 1.0, 0.0, 0.0),
        )
        assertEquals(RouteChoice.NATIVE, afterCooldown.selectedRoute)
        assertTrue(afterCooldown.reasonCodes.contains("ROUTE_SWITCH_TO_NATIVE"))
    }

    @Test
    fun fecDisabledForDownloadProfile() {
        val ewma = BitwiseEwmaEstimator()
        ewma.update(30.0, 1_000L)
        val ctrl = AdaptiveController()
        val dec = ctrl.step(
            nowMs = 1_500L,
            profile = TrafficProfile.DOWNLOAD,
            ewma = ewma,
            lossPct = 3.0,
            bandwidthMbps = 30.0,
        )
        assertEquals(FecMode.OFF, dec.fecMode)
        assertEquals(1.0, dec.bgPacerRatio, 1e-6)
    }

    // ------------------------------------------------------------------------
    // Swappable BackendConfig & Pluggable EngineAdapter / Reason Flags
    // ------------------------------------------------------------------------

    @Test
    fun backendConfigSanitizesPortsAndHostsCleanly() {
        val raw = BackendConfig(
            controlPlaneUrl = "  https://api.example.com/v1  ",
            relayHost = "  sg-edge.jiter.net ",
            relayPort = 99999,
            probeHost = "   ",
            probePort = 0,
            routingMode = RoutingMode.PRIVACY_ALWAYS_TUNNEL,
        )
        val clean = raw.sanitized()
        assertEquals("https://api.example.com/v1", clean.controlPlaneUrl)
        assertEquals("sg-edge.jiter.net", clean.relayHost)
        assertEquals(65535, clean.relayPort)
        assertEquals(BackendConfig.DEFAULT_PROBE_HOST, clean.probeHost)
        assertEquals(1, clean.probePort)
        assertTrue(clean.hasCustomRelay())
    }

    @Test
    fun kotlinEngineAdapterAndReasonFlagDecoderMatchContract() {
        val adapter = KotlinEngineAdapter()
        assertTrue(adapter.submitRtt(14.0, 1_000L))
        assertTrue(adapter.submitRtt(15.0, 2_000L))
        val out = adapter.step(2_500L, TrafficProfile.GAME, lossPct = 0.0, bandwidthMbps = 30.0)
        assertEquals(QualityState.GREEN, out.decision.qualityState)
        assertTrue((out.decision.qualityScore ?: 0.0) > 90.0)

        val decoded = NativeEngineBridge.decodeReasonFlags((1 shl 1) or (1 shl 6) or (1 shl 9) or (1 shl 12))
        assertTrue(decoded.contains("VETO_GAME_CRITICAL_LOSS"))
        assertTrue(decoded.contains("PACER_THROTTLE_BG"))
        assertTrue(decoded.contains("FEC_ACTIVE_K4"))
        assertTrue(decoded.contains("ROUTE_SWITCH_TO_RELAY"))
    }

    @Test
    fun languageManagerNormalizesIndonesianAndEnglishCodes() {
        assertEquals(AppLanguage.INDONESIAN, LanguageManager.fromLanguageCode("id"))
        assertEquals(AppLanguage.INDONESIAN, LanguageManager.fromLanguageCode("in"))
        assertEquals(AppLanguage.INDONESIAN, LanguageManager.fromLanguageCode("id-ID"))
        assertEquals(AppLanguage.ENGLISH, LanguageManager.fromLanguageCode("en-US"))
        assertEquals(AppLanguage.SYSTEM, LanguageManager.fromLanguageCode(""))

        assertEquals(
            AppLanguage.ENGLISH,
            LanguageManager.toggleIndonesianEnglish(AppLanguage.INDONESIAN, "en"),
        )
        assertEquals(
            AppLanguage.INDONESIAN,
            LanguageManager.toggleIndonesianEnglish(AppLanguage.ENGLISH, "id"),
        )
        assertEquals(
            AppLanguage.ENGLISH,
            LanguageManager.toggleIndonesianEnglish(AppLanguage.SYSTEM, "in"),
        )
        assertEquals(
            AppLanguage.INDONESIAN,
            LanguageManager.toggleIndonesianEnglish(AppLanguage.SYSTEM, "en"),
        )
    }

    // ------------------------------------------------------------------------
    // Stage 3: Relay Wire Protocol v1, Local UDP Handshake/Probe & TUN Queue
    // ------------------------------------------------------------------------

    @Test
    fun relayWireHeaderMatchesCAndRustGoldenBytes() {
        val hdr = WireHeader(
            version = RelayProtocol.WIRE_VERSION,
            msgType = RelayProtocol.MSG_DATA_FEC,
            trafficTier = RelayProtocol.TIER_GAME,
            flags = RelayProtocol.FLAG_FEC_PARITY,
            sessionId = 0x11223344,
            sequence = 42,
            payloadLen = 128,
            pacerQ8 = RelayProtocol.pacerRatioToQ8(0.35),
            fecMode = 2,
        )
        val packed = hdr.pack()
        val expected = byteArrayOf(
            0x4A, 0x54, 0x16, 0x02,
            0x11, 0x22, 0x33, 0x44,
            0x00, 0x00, 0x00, 0x2A,
            0x00, 0x80.toByte(), 0x59, 0x02,
        )
        assertArrayEquals(expected, packed)
        assertEquals(hdr, WireHeader.unpack(packed))

        // Corrupt magic rejected
        val bad = packed.copyOf()
        bad[0] = 0x00
        assertNull(WireHeader.unpack(bad))
    }

    @Test
    fun kotlinAdapterPrioritizesGamePacketsAheadOfBackground() {
        val adapter = KotlinEngineAdapter()
        val bgTcp = ByteArray(1200).apply {
            this[0] = 0x45 // IPv4
            this[9] = 6 // TCP bulk -> BACKGROUND
        }
        val gameUdp = ByteArray(96).apply {
            this[0] = 0x45 // IPv4
            this[9] = 17 // Small UDP -> GAME
        }
        assertTrue(adapter.enqueueTunPacket(bgTcp, bgTcp.size, 1_000L))
        assertTrue(adapter.enqueueTunPacket(gameUdp, gameUdp.size, 1_000L))

        val outBuf = ByteArray(2048)
        val outMeta = IntArray(2)
        assertTrue(adapter.dequeueScheduledPacket(1_000L, outBuf, outMeta))
        assertEquals(RelayProtocol.TIER_GAME, outMeta[0])
        assertEquals(gameUdp.size, outMeta[1])

        assertTrue(adapter.dequeueScheduledPacket(1_000L, outBuf, outMeta))
        assertEquals(RelayProtocol.TIER_BACKGROUND, outMeta[0])
        assertEquals(bgTcp.size, outMeta[1])
    }

    @Test
    fun relayTunnelClientConnectProbeAndEchoOverLocalUdp() {
        val serverSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        serverSock.soTimeout = 200
        val stopServer = AtomicBoolean(false)
        val gotGoodbye = CountDownLatch(1)

        val serverThread = Thread({
            val rx = ByteArray(2048)
            val pkt = DatagramPacket(rx, rx.size)
            while (!stopServer.get() && !serverSock.isClosed) {
                try {
                    pkt.length = rx.size
                    serverSock.receive(pkt)
                    val hdr = WireHeader.unpack(rx, pkt.length) ?: continue
                    val payloadStart = RelayProtocol.WIRE_HEADER_BYTES
                    when (hdr.msgType) {
                        RelayProtocol.MSG_HELLO_REQ -> {
                            val ackPayload = ByteArray(RelayProtocol.HELLO_ACK_BYTES)
                            RelayProtocol.putU16(ackPayload, 0, 1280)
                            RelayProtocol.putU16(ackPayload, 2, 0x03)
                            "JKT-1".toByteArray(Charsets.UTF_8).copyInto(ackPayload, 4)
                            val resp = WireHeader(
                                msgType = RelayProtocol.MSG_HELLO_ACK,
                                sessionId = hdr.sessionId,
                                sequence = 1,
                                payloadLen = ackPayload.size,
                            ).frameBytes(ackPayload)
                            serverSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        }
                        RelayProtocol.MSG_PROBE_REQ -> {
                            val txUs = RelayProtocol.getU64(rx, payloadStart)
                            val respPayload = ByteArray(RelayProtocol.PROBE_RESP_BYTES)
                            RelayProtocol.putU64(respPayload, 0, txUs)
                            RelayProtocol.putU32(respPayload, 8, 50) // 0.50% loss
                            RelayProtocol.putU32(respPayload, 12, 1_500) // 1.5ms queue
                            RelayProtocol.putU32(respPayload, 16, 3) // 3 FEC recoveries
                            RelayProtocol.putU16(respPayload, 20, hdr.pacerQ8)
                            RelayProtocol.putU16(respPayload, 22, hdr.fecMode)
                            val resp = WireHeader(
                                msgType = RelayProtocol.MSG_PROBE_RESP,
                                sessionId = hdr.sessionId,
                                sequence = 2,
                                payloadLen = respPayload.size,
                            ).frameBytes(respPayload)
                            serverSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        }
                        RelayProtocol.MSG_DATA_PLAIN -> {
                            val body = rx.copyOfRange(payloadStart, payloadStart + hdr.payloadLen)
                            val resp = WireHeader(
                                msgType = RelayProtocol.MSG_DATA_PLAIN,
                                trafficTier = hdr.trafficTier,
                                sessionId = hdr.sessionId,
                                sequence = 3,
                                payloadLen = body.size,
                            ).frameBytes(body)
                            serverSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        }
                        RelayProtocol.MSG_CONTROL -> {
                            if ((hdr.flags and RelayProtocol.FLAG_GOODBYE) != 0) {
                                gotGoodbye.countDown()
                            }
                        }
                    }
                } catch (_: Exception) {
                    // Timeout or closed
                }
            }
        }, "test-mock-relay").apply { start() }

        try {
            val echoedPayload = AtomicReference<ByteArray?>(null)
            val echoLatch = CountDownLatch(1)
            val client = RelayTunnelClient(
                onDownlinkPacket = { data ->
                    echoedPayload.set(data)
                    echoLatch.countDown()
                },
            )

            val cfg = BackendConfig(
                relayHost = "127.0.0.1",
                relayPort = serverSock.localPort,
            )
            assertTrue(client.connect(cfg, TrafficProfile.GAME) { true })
            assertTrue(client.isConnected)

            val probe = client.probeRelay(TrafficProfile.GAME, FecMode.XOR_K2_INTERLEAVED, 0.35)
            assertTrue(probe.reachable)
            assertEquals("JKT-1", probe.relayRegion)
            assertEquals(3L, probe.relayFecRecovered)
            assertNotNull(probe.routeMetrics)
            assertEquals(0.5, probe.routeMetrics!!.lossPct, 1e-6)

            val samplePkt = "JITER_STAGE3_UDP_TEST".toByteArray(Charsets.UTF_8)
            assertTrue(
                client.sendDataPacket(
                    trafficTier = RelayProtocol.TIER_STREAMING,
                    rawIpv4 = samplePkt,
                    length = samplePkt.size,
                    fecMode = FecMode.OFF,
                    bgPacerRatio = 0.5,
                ),
            )
            assertTrue(echoLatch.await(1, TimeUnit.SECONDS))
            assertArrayEquals(samplePkt, echoedPayload.get())

            client.disconnect(sendGoodbye = true)
            assertFalse(client.isConnected)
            assertTrue(gotGoodbye.await(1, TimeUnit.SECONDS))
        } finally {
            stopServer.set(true)
            serverSock.close()
            serverThread.join(1_000L)
        }
    }

    // ------------------------------------------------------------------------
    // Stage 4: Cross-Language AEAD Golden Vector, ECDHE P-256, Replay & UID
    // ------------------------------------------------------------------------

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }

    @Test
    fun stage4CryptoGoldenVectorMatchesRustByteForByte() {
        val pskKey = RelayCrypto.derivePskKey("jiter-golden-psk-2026")
        assertArrayEquals(
            hexToBytes("9716cac97a20451428ec0851a9cf6292a73eb7be982935df53a64205f0a36c96"),
            pskKey,
        )

        val ecdhShared = ByteArray(32) { 0x42 }
        val cNonce = ByteArray(16) { 0x11 }
        val sNonce = ByteArray(16) { 0x22 }
        val sessionId = 0x11223344

        val keys = RelayCrypto.deriveSessionKeys(ecdhShared, pskKey, cNonce, sNonce, sessionId)
        assertArrayEquals(
            hexToBytes("f300fec671057d5c58611466e5a64277de822f4eb866a5d5b56ee2e4b13ca99b"),
            keys.c2sKey,
        )
        assertArrayEquals(
            hexToBytes("072a0d8ed9b240be40601291e593b2a6d1a5de5ae97b4bef54d171979a665bd4"),
            keys.s2cKey,
        )
        assertArrayEquals(hexToBytes("8266924c"), keys.c2sIv)
        assertArrayEquals(hexToBytes("e64d89ea"), keys.s2cIv)

        val clientCipher = SessionCipher.forClient(keys)
        val serverCipher = SessionCipher.forServer(keys)

        val aadHdr = WireHeader(
            version = RelayProtocol.WIRE_VERSION,
            msgType = RelayProtocol.MSG_DATA_PLAIN,
            trafficTier = RelayProtocol.TIER_GAME,
            flags = RelayProtocol.FLAG_ENCRYPTED,
            sessionId = sessionId,
            sequence = 7,
            payloadLen = 16 + RelayCrypto.AEAD_TAG_BYTES,
            pacerQ8 = 89,
            fecMode = 2,
        ).pack()

        val plaintext = "JITER_AEAD_CHECK".toByteArray(Charsets.UTF_8)
        val ct = requireNotNull(clientCipher.encrypt(sessionId, 7, aadHdr, plaintext))
        assertArrayEquals(
            hexToBytes("6352f703709ce93a8853ee5804a31ac16f9e112af1230e8aa353a3f6c0e2d361"),
            ct,
        )

        // Tampering 1 bit of AAD header must fail Poly1305 verification
        val badAad = aadHdr.copyOf()
        badAad[14] = (badAad[14].toInt() xor 0x01).toByte()
        assertNull(serverCipher.decryptAndCheckReplay(sessionId, 7, badAad, ct))

        // Valid decryption succeeds bit-exact
        val decrypted = requireNotNull(serverCipher.decryptAndCheckReplay(sessionId, 7, aadHdr, ct))
        assertArrayEquals(plaintext, decrypted)

        // Exact replay must be dropped
        assertNull(serverCipher.decryptAndCheckReplay(sessionId, 7, aadHdr, ct))

        // Empty plaintext (e.g. encrypted GOODBYE) works cleanly with 16B Poly1305 tag
        val byeAad = WireHeader(
            msgType = RelayProtocol.MSG_CONTROL,
            flags = RelayProtocol.FLAG_GOODBYE or RelayProtocol.FLAG_ENCRYPTED,
            sessionId = sessionId,
            sequence = 8,
            payloadLen = RelayCrypto.AEAD_TAG_BYTES,
        ).pack()
        val byeCt = requireNotNull(clientCipher.encrypt(sessionId, 8, byeAad, ByteArray(0), 0))
        assertEquals(RelayCrypto.AEAD_TAG_BYTES, byeCt.size)
        val byePlain = requireNotNull(serverCipher.decryptAndCheckReplay(sessionId, 8, byeAad, byeCt))
        assertEquals(0, byePlain.size)
    }

    @Test
    fun stage4EcdheP256ReplayWindowAndEncryptedPayloads() {
        val clientKp = EphemeralP256KeyPair.generate()
        val serverKp = EphemeralP256KeyPair.generate()
        assertEquals(RelayCrypto.P256_UNCOMPRESSED_PUB_BYTES, clientKp.publicUncompressed.size)
        assertEquals(0x04.toByte(), clientKp.publicUncompressed[0])

        val sharedA = requireNotNull(clientKp.diffieHellman(serverKp.publicUncompressed))
        val sharedB = requireNotNull(serverKp.diffieHellman(clientKp.publicUncompressed))
        assertEquals(32, sharedA.size)
        assertArrayEquals(sharedA, sharedB)

        // Encrypted HELLO_REQ & HELLO_ACK round-trip
        val pskKey = RelayCrypto.derivePskKey("stage4-test-psk")
        val cNonce = RelayCrypto.randomNonce16()
        val sNonce = RelayCrypto.randomNonce16()
        val sid = 0x55AA1234

        val reqRaw = EncryptedHelloReqPayload.buildSigned(
            base = HelloReqPayload(0, 0, 0, 1280, 450),
            clientPub = clientKp.publicUncompressed,
            clientNonce = cNonce,
            pskKey = pskKey,
            sessionId = sid,
        )
        val expectedReqTag = RelayCrypto.computeHelloReqTag(
            pskKey,
            sid,
            reqRaw.copyOfRange(0, RelayProtocol.ENCRYPTED_HELLO_REQ_BODY_BEFORE_TAG),
        )
        val unpackedReq = requireNotNull(EncryptedHelloReqPayload.unpack(reqRaw))
        assertArrayEquals(clientKp.publicUncompressed, unpackedReq.clientPub)
        assertTrue(RelayCrypto.constantTimeEquals(expectedReqTag, unpackedReq.authTag))

        val ackRaw = EncryptedHelloAckPayload.buildSigned(
            base = HelloAckPayload(
                acceptedMtu = 1280,
                relayCaps = RelayProtocol.RELAY_CAP_AEAD_CHACHA20 or RelayProtocol.RELAY_CAP_TUN_NAT,
                regionTag = "JKT-TUN",
            ),
            assignedIpv4 = byteArrayOf(10, 77, 0, 42),
            serverPub = serverKp.publicUncompressed,
            serverNonce = sNonce,
            clientNonce = cNonce,
            pskKey = pskKey,
            sessionId = sid,
        )
        val unpackedAck = requireNotNull(EncryptedHelloAckPayload.unpack(ackRaw))
        assertEquals("10.77.0.42", unpackedAck.assignedIpv4String)
        assertEquals("JKT-TUN", unpackedAck.base.regionTag)
        val expectedAckTag = RelayCrypto.computeHelloAckTag(
            pskKey,
            sid,
            cNonce,
            unpackedAck.bodyBeforeTag,
        )
        assertTrue(RelayCrypto.constantTimeEquals(expectedAckTag, unpackedAck.authTag))

        // ReplayWindow boundary cases (Stage 6.5: 2048-packet WireGuard / RFC 6479 window)
        val rw = ReplayWindow()
        assertFalse(rw.wouldAccept(0))
        assertTrue(rw.wouldAccept(10))
        rw.markAccepted(10)
        assertFalse(rw.wouldAccept(10))
        assertTrue(rw.wouldAccept(5))
        rw.markAccepted(5)
        assertFalse(rw.wouldAccept(5))
        rw.markAccepted(100)
        assertTrue(rw.wouldAccept(36))  // 100 - 36 == 64 -> accepted under 2048 window (fixes jitter drops)
        assertTrue(rw.wouldAccept(37))
        rw.markAccepted(2_100)
        assertFalse(rw.wouldAccept(52)) // 2100 - 52 == 2048 -> outside 2048 window
        assertTrue(rw.wouldAccept(53))  // 2100 - 53 == 2047 -> inside 2048 window
    }

    @Test
    fun stage4EncryptedUdpHandshakeProbeEchoAndGoodbye() {
        val psk = "unit-test-aead-psk-2026"
        val pskKey = RelayCrypto.derivePskKey(psk)

        val serverSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        serverSock.soTimeout = 200
        val stopServer = AtomicBoolean(false)
        val gotEncryptedGoodbye = CountDownLatch(1)

        val serverThread = Thread({
            val rx = ByteArray(2048)
            val pkt = DatagramPacket(rx, rx.size)
            var serverCipher: SessionCipher? = null
            var txSeq = 0

            while (!stopServer.get() && !serverSock.isClosed) {
                try {
                    pkt.length = rx.size
                    serverSock.receive(pkt)
                    val hdr = WireHeader.unpack(rx, pkt.length) ?: continue
                    if ((hdr.flags and RelayProtocol.FLAG_ENCRYPTED) == 0) continue

                    val payloadStart = RelayProtocol.WIRE_HEADER_BYTES
                    val payloadEnd = payloadStart + hdr.payloadLen
                    if (payloadEnd > pkt.length) continue

                    if (hdr.msgType == RelayProtocol.MSG_HELLO_REQ) {
                        val reqBytes = rx.copyOfRange(payloadStart, payloadEnd)
                        val req = EncryptedHelloReqPayload.unpack(reqBytes) ?: continue
                        val expectedTag = RelayCrypto.computeHelloReqTag(
                            pskKey,
                            hdr.sessionId,
                            reqBytes.copyOfRange(0, RelayProtocol.ENCRYPTED_HELLO_REQ_BODY_BEFORE_TAG),
                        )
                        if (!RelayCrypto.constantTimeEquals(expectedTag, req.authTag)) continue

                        val serverKp = EphemeralP256KeyPair.generate()
                        val serverNonce = RelayCrypto.randomNonce16()
                        val shared = serverKp.diffieHellman(req.clientPub) ?: continue
                        val keys = RelayCrypto.deriveSessionKeys(
                            shared,
                            pskKey,
                            req.clientNonce,
                            serverNonce,
                            hdr.sessionId,
                        )
                        serverCipher = SessionCipher.forServer(keys)

                        val ackBytes = EncryptedHelloAckPayload.buildSigned(
                            base = HelloAckPayload(
                                acceptedMtu = 1280,
                                relayCaps = RelayProtocol.RELAY_CAP_AEAD_CHACHA20 or RelayProtocol.RELAY_CAP_TUN_NAT,
                                regionTag = "SG-AEAD",
                            ),
                            assignedIpv4 = byteArrayOf(10, 77, 0, 9),
                            serverPub = serverKp.publicUncompressed,
                            serverNonce = serverNonce,
                            clientNonce = req.clientNonce,
                            pskKey = pskKey,
                            sessionId = hdr.sessionId,
                        )

                        txSeq += 1
                        val resp = WireHeader(
                            msgType = RelayProtocol.MSG_HELLO_ACK,
                            flags = RelayProtocol.FLAG_ENCRYPTED,
                            sessionId = hdr.sessionId,
                            sequence = txSeq,
                            payloadLen = ackBytes.size,
                        ).frameBytes(ackBytes)
                        serverSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        continue
                    }

                    val cipher = serverCipher ?: continue
                    val aad = rx.copyOfRange(0, RelayProtocol.WIRE_HEADER_BYTES)
                    val plain = cipher.decryptAndCheckReplay(
                        hdr.sessionId,
                        hdr.sequence,
                        aad,
                        rx,
                        payloadStart,
                        hdr.payloadLen,
                    ) ?: continue

                    fun sendEnc(msgType: Int, tier: Int, body: ByteArray) {
                        txSeq += 1
                        val respHdr = WireHeader(
                            msgType = msgType,
                            trafficTier = tier,
                            flags = RelayProtocol.FLAG_ENCRYPTED,
                            sessionId = hdr.sessionId,
                            sequence = txSeq,
                            payloadLen = body.size + RelayCrypto.AEAD_TAG_BYTES,
                        ).pack()
                        val ct = cipher.encrypt(hdr.sessionId, txSeq, respHdr, body) ?: return
                        val wire = ByteArray(respHdr.size + ct.size)
                        respHdr.copyInto(wire, 0)
                        ct.copyInto(wire, respHdr.size)
                        serverSock.send(DatagramPacket(wire, wire.size, pkt.address, pkt.port))
                    }

                    when (hdr.msgType) {
                        RelayProtocol.MSG_PROBE_REQ -> {
                            val txUs = RelayProtocol.getU64(plain, 0)
                            val respPayload = ByteArray(RelayProtocol.PROBE_RESP_BYTES)
                            RelayProtocol.putU64(respPayload, 0, txUs)
                            RelayProtocol.putU32(respPayload, 8, 25)
                            RelayProtocol.putU32(respPayload, 12, 800)
                            RelayProtocol.putU32(respPayload, 16, 4)
                            RelayProtocol.putU16(respPayload, 20, hdr.pacerQ8)
                            RelayProtocol.putU16(respPayload, 22, hdr.fecMode)
                            sendEnc(RelayProtocol.MSG_PROBE_RESP, hdr.trafficTier, respPayload)
                        }
                        RelayProtocol.MSG_DATA_PLAIN -> {
                            sendEnc(RelayProtocol.MSG_DATA_PLAIN, hdr.trafficTier, plain)
                        }
                        RelayProtocol.MSG_CONTROL -> {
                            if ((hdr.flags and RelayProtocol.FLAG_GOODBYE) != 0) {
                                gotEncryptedGoodbye.countDown()
                            }
                        }
                    }
                } catch (_: Exception) {
                    // Timeout or closed
                }
            }
        }, "test-mock-aead-relay").apply { start() }

        try {
            val echoedPayload = AtomicReference<ByteArray?>(null)
            val echoLatch = CountDownLatch(1)
            val client = RelayTunnelClient(
                onDownlinkPacket = { data ->
                    echoedPayload.set(data)
                    echoLatch.countDown()
                },
            )

            // Wrong PSK must fail handshake cleanly
            val badCfg = BackendConfig(
                relayHost = "127.0.0.1",
                relayPort = serverSock.localPort,
                relayPsk = "wrong-psk",
                tunnelScope = TunnelScope.FULL_INTERNET_TUNNEL,
            )
            assertFalse(client.connect(badCfg, TrafficProfile.GAME) { true })
            assertFalse(client.isEncrypted)

            // Valid PSK succeeds with AEAD + dynamic assigned IPv4
            val goodCfg = badCfg.copy(relayPsk = psk)
            assertTrue(client.connect(goodCfg, TrafficProfile.GAME) { true })
            assertTrue(client.isConnected)
            assertTrue(client.isEncrypted)
            assertEquals("10.77.0.9", client.assignedIpv4)

            val probe = client.probeRelay(TrafficProfile.GAME, FecMode.XOR_K2_INTERLEAVED, 0.30)
            assertTrue(probe.reachable)
            assertEquals("SG-AEAD", probe.relayRegion)
            assertEquals(4L, probe.relayFecRecovered)

            val secretPkt = "JITER_STAGE4_AEAD_UDP_PAYLOAD".toByteArray(Charsets.UTF_8)
            assertTrue(
                client.sendDataPacket(
                    trafficTier = RelayProtocol.TIER_GAME,
                    rawIpv4 = secretPkt,
                    length = secretPkt.size,
                    fecMode = FecMode.OFF,
                    bgPacerRatio = 0.30,
                ),
            )
            assertTrue(echoLatch.await(1, TimeUnit.SECONDS))
            assertArrayEquals(secretPkt, echoedPayload.get())

            client.disconnect(sendGoodbye = true)
            assertFalse(client.isConnected)
            assertFalse(client.isEncrypted)
            assertTrue(gotEncryptedGoodbye.await(1, TimeUnit.SECONDS))
        } finally {
            stopServer.set(true)
            serverSock.close()
            serverThread.join(1_000L)
        }
    }

    @Test
    fun stage4UidFlowClassifierAndBackendConfigTunnelScope() {
        assertEquals(
            RelayProtocol.TIER_GAME,
            UidFlowClassifier.classifyPackages(arrayOf("com.mobile.legends")),
        )
        assertEquals(
            RelayProtocol.TIER_STREAMING,
            UidFlowClassifier.classifyPackages(arrayOf("com.google.android.youtube")),
        )
        assertEquals(
            RelayProtocol.TIER_BACKGROUND,
            UidFlowClassifier.classifyPackages(arrayOf("com.android.providers.downloads")),
        )
        assertEquals(
            -1,
            UidFlowClassifier.classifyPackages(arrayOf("com.example.notepad")),
        )

        val cfg = BackendConfig(
            relayHost = "  jkt-vps.jiter.net ",
            relayPsk = "  my-secret-psk  ",
            tunnelScope = TunnelScope.FULL_INTERNET_TUNNEL,
        ).sanitized()
        assertEquals("my-secret-psk", cfg.relayPsk)
        assertTrue(cfg.hasRelayPsk())
        assertEquals(TunnelScope.FULL_INTERNET_TUNNEL, cfg.tunnelScope)
        assertTrue(cfg.summaryLabel().contains("Full TUN"))
        assertTrue(cfg.summaryLabel().contains("AEAD"))
    }

    // ------------------------------------------------------------------------
    // Stage 5: OS Category UID Detection, Packet Auto-Profile & Control Plane
    // ------------------------------------------------------------------------

    @Test
    fun stage5UidFlowClassifierUsesAndroidOsCategoryAndLegacyGameFlag() {
        // Brand-new Play Store game NOT in any hardcoded allowlist -> detected via CATEGORY_GAME!
        assertEquals(
            RelayProtocol.TIER_GAME,
            UidFlowClassifier.classifyAppMetadata(
                category = ApplicationInfo.CATEGORY_GAME,
                isLegacyGameFlag = false,
                packages = arrayOf("com.brandnew.indie.arena2026"),
            ),
        )
        // Legacy game flag fallback
        assertEquals(
            RelayProtocol.TIER_GAME,
            UidFlowClassifier.classifyAppMetadata(
                category = ApplicationInfo.CATEGORY_UNDEFINED,
                isLegacyGameFlag = true,
                packages = arrayOf("com.old.game"),
            ),
        )
        // Video / Audio OS category -> STREAMING
        assertEquals(
            RelayProtocol.TIER_STREAMING,
            UidFlowClassifier.classifyAppMetadata(
                category = ApplicationInfo.CATEGORY_VIDEO,
                isLegacyGameFlag = false,
                packages = arrayOf("com.newvideo.player"),
            ),
        )
        assertEquals(
            RelayProtocol.TIER_STREAMING,
            UidFlowClassifier.classifyAppMetadata(
                category = ApplicationInfo.CATEGORY_AUDIO,
                isLegacyGameFlag = false,
                packages = arrayOf("com.newmusic.stream"),
            ),
        )
        // Uncategorized sideloaded game falls back to curated package hints
        assertEquals(
            RelayProtocol.TIER_GAME,
            UidFlowClassifier.classifyAppMetadata(
                category = ApplicationInfo.CATEGORY_UNDEFINED,
                isLegacyGameFlag = false,
                packages = arrayOf("com.mobile.legends"),
            ),
        )
    }

    @Test
    fun stage5TrafficAutoProfileDetectorHandlesGameStreamingConcurrentAndStickyWindows() {
        val detector = TrafficAutoProfileDetector(
            gameStickyMs = 15_000L,
            streamingStickyMs = 10_000L,
            downloadStickyMs = 8_000L,
            burstWindowMs = 3_000L,
        )

        // Initially idle -> Safe Balanced
        val init = detector.evaluate(1_000L)
        assertEquals(TrafficProfile.SAFE_BALANCED, init.profile)
        assertFalse(init.detectedFromPackets)

        // 1 UID-confirmed Game packet activates GAME immediately
        detector.recordPacket(RelayProtocol.TIER_GAME, 96, uidMatched = true, nowMs = 2_000L)
        val gameState = detector.evaluate(2_500L)
        assertEquals(TrafficProfile.GAME, gameState.profile)
        assertTrue(gameState.detectedFromPackets)
        assertFalse(gameState.concurrentStreaming)

        // Concurrent Streaming arrives while Game is still sticky (e.g. PiP YouTube during game)
        detector.recordPacket(RelayProtocol.TIER_STREAMING, 1200, uidMatched = true, nowMs = 10_000L)
        val concurrent = detector.evaluate(10_500L)
        assertEquals(TrafficProfile.GAME, concurrent.profile)
        assertTrue(concurrent.concurrentStreaming)

        // After Game sticky window expires (> 2_000 + 15_000), transitions cleanly to STREAMING
        val streamOnly = detector.evaluate(18_000L)
        assertEquals(TrafficProfile.STREAMING, streamOnly.profile)
        assertFalse(streamOnly.concurrentStreaming)

        // After Streaming expires (> 10_000 + 10_000), heavy Background bulk triggers DOWNLOAD
        for (i in 0 until 60) {
            detector.recordPacket(RelayProtocol.TIER_BACKGROUND, 1300, uidMatched = false, nowMs = 22_000L + i * 10L)
        }
        val dl = detector.evaluate(23_000L)
        assertEquals(TrafficProfile.DOWNLOAD, dl.profile)
        assertNotNull(dl.observedGoodputMbps)

        // After Download window goes quiet -> returns to SAFE_BALANCED
        val idleAgain = detector.evaluate(35_000L)
        assertEquals(TrafficProfile.SAFE_BALANCED, idleAgain.profile)
        assertFalse(idleAgain.detectedFromPackets)
    }

    @Test
    fun stage5ControlPlaneClientParsesBootstrapAndAppliesConfigOverLocalHttp() {
        val capturedAppKey = AtomicReference<String?>("")
        val capturedRequestLine = AtomicReference<String?>("")
        val bodyBytes = """
            {
              "ok": true,
              "source": "supabase",
              "ttlSeconds": 300,
              "policy": {
                "tunnelScope": "FULL_INTERNET_TUNNEL",
                "routingMode": "PRIVACY_ALWAYS_TUNNEL",
                "failurePolicy": "FAIL_OPEN",
                "fecPolicy": "AUTO_ADAPTIVE",
                "probeHost": "1.1.1.1",
                "probePort": 443
              },
              "nodes": [
                {
                  "id": "jkt-1",
                  "region": "JKT-1",
                  "host": "203.0.113.10",
                  "port": 51820,
                  "psk": "auto-distributed-psk-jkt",
                  "priority": 1
                },
                {
                  "id": "sg-1",
                  "region": "SG-1",
                  "host": "198.51.100.20",
                  "port": 51820,
                  "psk": "auto-distributed-psk-sg",
                  "priority": 2
                }
              ]
            }
        """.trimIndent().toByteArray(Charsets.UTF_8)

        val serverSocket = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val serverThread = Thread({
            try {
                serverSocket.accept().use { client ->
                    client.soTimeout = 2_000
                    val reader = BufferedReader(InputStreamReader(client.getInputStream(), Charsets.UTF_8))
                    capturedRequestLine.set(reader.readLine())
                    var contentLength = 0
                    while (true) {
                        val line = reader.readLine() ?: break
                        if (line.isEmpty()) break
                        val colon = line.indexOf(':')
                        if (colon > 0) {
                            val name = line.substring(0, colon).trim()
                            val value = line.substring(colon + 1).trim()
                            if (name.equals("X-Jiter-App-Key", ignoreCase = true)) {
                                capturedAppKey.set(value)
                            } else if (name.equals("Content-Length", ignoreCase = true)) {
                                contentLength = value.toIntOrNull() ?: 0
                            }
                        }
                    }
                    if (contentLength > 0) {
                        val reqBuf = CharArray(contentLength)
                        var read = 0
                        while (read < contentLength) {
                            val n = reader.read(reqBuf, read, contentLength - read)
                            if (n <= 0) break
                            read += n
                        }
                    }
                    val headers = (
                        "HTTP/1.1 200 OK\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${bodyBytes.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.US_ASCII)
                    val out = client.getOutputStream()
                    out.write(headers)
                    out.write(bodyBytes)
                    out.flush()
                }
            } catch (_: Exception) {
                // Socket closed during teardown
            }
        }, "test-control-plane-http").apply {
            isDaemon = true
            start()
        }

        try {
            val baseUrl = "http://127.0.0.1:${serverSocket.localPort}"
            val result = requireNotNull(
                ControlPlaneClient.bootstrap(
                    baseUrl = baseUrl,
                    appKey = "dev-secret-app-key",
                    preferredRegion = "JKT",
                    networkType = "Wi-Fi",
                    appVersion = "0.6.0-stage5-onetap",
                ),
            )
            assertEquals("POST /api/v1/session/bootstrap HTTP/1.1", capturedRequestLine.get())
            assertEquals("dev-secret-app-key", capturedAppKey.get())
            assertEquals("supabase", result.source)
            assertEquals(2, result.nodes.size)
            assertEquals("JKT-1", result.nodes[0].region)
            assertEquals("203.0.113.10", result.nodes[0].host)
            assertEquals(TunnelScope.FULL_INTERNET_TUNNEL, result.policy.tunnelScope)

            val effective = ControlPlaneClient.applyToConfig(
                base = BackendConfig(controlPlaneUrl = baseUrl),
                node = result.nodes[0],
                policy = result.policy,
            )
            assertEquals("203.0.113.10", effective.relayHost)
            assertEquals(51820, effective.relayPort)
            assertEquals("auto-distributed-psk-jkt", effective.relayPsk)
            assertEquals(TunnelScope.FULL_INTERNET_TUNNEL, effective.tunnelScope)
            assertEquals(RoutingMode.PRIVACY_ALWAYS_TUNNEL, effective.routingMode)
        } finally {
            serverSocket.close()
            serverThread.join(1_000L)
        }
    }

    // ------------------------------------------------------------------------
    // Stage 6: Hybrid Local Traffic Shaper (IPv4/UDP Codec + Real Loopback NAT)
    // ------------------------------------------------------------------------

    @Test
    fun stage6Ipv4PacketCodecBuildsAndParsesUdpWithValidChecksums() {
        val srcIp = byteArrayOf(10, 77, 0, 2)
        val dstIp = byteArrayOf(1, 1, 1, 1)
        val payload = "JITER_DNS_FASTPATH_CHECK".toByteArray(Charsets.UTF_8)

        val pkt = Ipv4PacketCodec.buildIpv4UdpPacket(
            srcIp = srcIp,
            srcPort = 54321,
            dstIp = dstIp,
            dstPort = 53,
            payload = payload,
            identification = 0x1234,
        )

        assertEquals(28 + payload.size, pkt.size)
        assertEquals(Ipv4PacketCodec.PROTO_UDP, Ipv4PacketCodec.getProtocol(pkt, pkt.size))
        assertEquals(53, Ipv4PacketCodec.getDstPort(pkt, pkt.size))
        // RFC 1071 verification: checksum over IPv4 header including checksum field must equal 0
        assertEquals(0, Ipv4PacketCodec.onesComplementChecksum(pkt, 0, 20))

        val parsed = requireNotNull(Ipv4PacketCodec.parseIpv4Udp(pkt, pkt.size))
        assertArrayEquals(srcIp, parsed.srcIp)
        assertArrayEquals(dstIp, parsed.dstIp)
        assertEquals(54321, parsed.srcPort)
        assertEquals(53, parsed.dstPort)
        assertEquals(payload.size, parsed.payloadLength)
        assertArrayEquals(
            payload,
            pkt.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength),
        )
        assertFalse(Ipv4PacketCodec.isMulticastOrBroadcast(dstIp))
        assertTrue(Ipv4PacketCodec.isMulticastOrBroadcast(byteArrayOf(224.toByte(), 0, 0, 251.toByte())))
    }

    @Test
    fun stage6LocalTrafficShaperForwardsRealUdpEchoOverLoopback() {
        val echoServer = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        echoServer.soTimeout = 300
        val stopEcho = AtomicBoolean(false)
        val echoThread = Thread({
            val buf = ByteArray(2048)
            val dp = DatagramPacket(buf, buf.size)
            while (!stopEcho.get() && !echoServer.isClosed) {
                try {
                    dp.length = buf.size
                    echoServer.receive(dp)
                    val reply = ("ECHO:" + String(buf, 0, dp.length, Charsets.UTF_8))
                        .toByteArray(Charsets.UTF_8)
                    echoServer.send(DatagramPacket(reply, reply.size, dp.address, dp.port))
                } catch (_: Exception) {
                    // Timeout or closed
                }
            }
        }, "test-stage6-udp-echo").apply {
            isDaemon = true
            start()
        }

        val downlinkLatch = CountDownLatch(1)
        val downlinkPacket = AtomicReference<ByteArray?>(null)
        val shaper = LocalTrafficShaper(
            protectDatagram = { true },
            protectStream = { true },
            onDownlinkPacket = { buf, len ->
                downlinkPacket.set(buf.copyOf(len))
                downlinkLatch.countDown()
            },
            tcpBackendFactory = { _, _ -> null }, // UDP-only path verified in JVM; Rust smoltcp verified by cargo test
        )

        try {
            assertTrue(shaper.start(mtu = 1280))
            shaper.updatePacer(ratio = 0.35, linkMbps = 18.0)

            val fakeClientIp = byteArrayOf(10, 77, 0, 2)
            val loopbackIp = byteArrayOf(127, 0, 0, 1)
            val queryPayload = "PING_STAGE6_LOCAL".toByteArray(Charsets.UTF_8)
            val outboundIpv4 = Ipv4PacketCodec.buildIpv4UdpPacket(
                srcIp = fakeClientIp,
                srcPort = 49152,
                dstIp = loopbackIp,
                dstPort = echoServer.localPort,
                payload = queryPayload,
            )

            shaper.submitScheduledPacket(outboundIpv4, outboundIpv4.size, RelayProtocol.TIER_GAME)
            assertTrue("Expected downlink UDP echo packet", downlinkLatch.await(2, TimeUnit.SECONDS))

            val replyRaw = requireNotNull(downlinkPacket.get())
            assertEquals(0, Ipv4PacketCodec.onesComplementChecksum(replyRaw, 0, 20))
            val parsedReply = requireNotNull(Ipv4PacketCodec.parseIpv4Udp(replyRaw, replyRaw.size))
            assertArrayEquals(loopbackIp, parsedReply.srcIp)
            assertEquals(echoServer.localPort, parsedReply.srcPort)
            assertArrayEquals(fakeClientIp, parsedReply.dstIp)
            assertEquals(49152, parsedReply.dstPort)

            val replyText = String(
                replyRaw,
                parsedReply.payloadOffset,
                parsedReply.payloadLength,
                Charsets.UTF_8,
            )
            assertEquals("ECHO:PING_STAGE6_LOCAL", replyText)

            val st = shaper.stats()
            assertTrue(st.txPackets >= 1L)
            assertTrue(st.rxPackets >= 1L)
            assertTrue(st.activeUdpFlows >= 1)
        } finally {
            shaper.stop()
            stopEcho.set(true)
            echoServer.close()
            echoThread.join(1_000L)
        }
    }

    @Test
    fun stage6HybridAutoTunnelScopeDefaultsAndLocalShaperSummary() {
        val defaultCfg = BackendConfig().sanitized()
        assertEquals(TunnelScope.HYBRID_AUTO, defaultCfg.tunnelScope)
        assertTrue(defaultCfg.summaryLabel().contains("Hybrid TUN"))

        val localOnly = BackendConfig(tunnelScope = TunnelScope.LOCAL_SHAPER_ONLY).sanitized()
        assertTrue(localOnly.summaryLabel().contains("Local Shaper"))
    }

    // ------------------------------------------------------------------------
    // Stage 6.2: Auto-Profile Accuracy & High-Throughput Local Shaper Fixes
    // ------------------------------------------------------------------------

    @Test
    fun stage62ControlPacketsNeverFalseTriggerGameMode() {
        val detector = TrafficAutoProfileDetector()
        var nowMs = 1_000L

        // Simulate heavy browsing/download control plane: TCP ACKs (<=96B), DNS (53), ICMP, small QUIC (443)
        for (i in 0 until 50) {
            detector.recordPacket(
                tier = RelayProtocol.TIER_GAME,
                byteLength = 52,
                uidMatched = false,
                nowMs = nowMs + i * 10L,
                protocol = 6,
                dstPort = 443,
                isControlPacket = true,
            )
        }
        for (i in 0 until 30) {
            detector.recordPacket(
                tier = RelayProtocol.TIER_GAME,
                byteLength = 72,
                uidMatched = false,
                nowMs = nowMs + 600L + i * 10L,
                protocol = 17,
                dstPort = 53,
                isControlPacket = true,
            )
        }
        for (i in 0 until 20) {
            detector.recordPacket(
                tier = RelayProtocol.TIER_GAME,
                byteLength = 64,
                uidMatched = false,
                nowMs = nowMs + 1_000L + i * 10L,
                protocol = 1,
                dstPort = 0,
                isControlPacket = true,
            )
            detector.recordPacket(
                tier = RelayProtocol.TIER_GAME,
                byteLength = 180,
                uidMatched = false,
                nowMs = nowMs + 1_200L + i * 10L,
                protocol = 17,
                dstPort = 443,
                isControlPacket = false,
            )
        }

        val afterWebControl = detector.evaluate(nowMs + 1_500L)
        assertEquals(TrafficProfile.SAFE_BALANCED, afterWebControl.profile)
        assertFalse(afterWebControl.detectedFromPackets)

        // Genuine non-web/non-DNS game UDP burst (>= 15 pkts) triggers GAME cleanly
        nowMs += 4_000L
        for (i in 0 until 18) {
            detector.recordPacket(
                tier = RelayProtocol.TIER_GAME,
                byteLength = 110,
                uidMatched = false,
                nowMs = nowMs + i * 20L,
                protocol = 17,
                dstPort = 5001,
                isControlPacket = false,
            )
        }
        val afterRealGameUdp = detector.evaluate(nowMs + 500L)
        assertEquals(TrafficProfile.GAME, afterRealGameUdp.profile)
        assertTrue(afterRealGameUdp.detectedFromPackets)
        assertFalse(afterRealGameUdp.uidVerified)
    }

    @Test
    fun stage62DownlinkBytesMeasureHighSpeedGoodputAndSeparateBrowsingFromDownload() {
        val detector = TrafficAutoProfileDetector()

        // Normal Chrome browsing with small page loads stays BROWSER (not GAME or DOWNLOAD)
        detector.recordPacket(
            tier = RelayProtocol.TIER_STREAMING,
            byteLength = 512,
            uidMatched = true,
            nowMs = 1_000L,
            protocol = 6,
            dstPort = 443,
            uidProfile = TrafficProfile.BROWSER,
        )
        detector.recordDownlinkBytes(RelayProtocol.TIER_STREAMING, 120_000, isUdp = false, nowMs = 1_200L)
        val browsing = detector.evaluate(1_500L)
        assertEquals(TrafficProfile.BROWSER, browsing.profile)

        // Sustained 5 MB downlink over 1 second -> transitions to DOWNLOAD and reports real ~40 Mbps goodput
        for (i in 0 until 80) {
            detector.recordDownlinkBytes(
                tier = RelayProtocol.TIER_BACKGROUND,
                byteLength = 65_536,
                isUdp = false,
                nowMs = 2_000L + i * 12L,
            )
        }
        val downloading = detector.evaluate(2_960L)
        assertEquals(TrafficProfile.DOWNLOAD, downloading.profile)
        val goodput = requireNotNull(downloading.observedGoodputMbps)
        assertTrue("Expected real downlink goodput >= 20 Mbps, got $goodput", goodput >= 20.0)
    }

    @Test
    fun stage62FlowTupleCacheCachesHitsExpiresTtlAndEvictsLru() {
        val cache = FlowTupleCache<FlowClassification>(maxEntries = 2, ttlMs = 30_000L)
        val k1 = FlowTupleKey(6, 0x0A4D0002, 50001, 0x01010101, 443)
        val k2 = FlowTupleKey(6, 0x0A4D0002, 50002, 0x08080808, 443)
        val k3 = FlowTupleKey(17, 0x0A4D0002, 50003, 0x08080404, 5001)

        val browserFlow = FlowClassification(-1, TrafficProfile.BROWSER)
        val downloadFlow = FlowClassification(RelayProtocol.TIER_BACKGROUND, TrafficProfile.DOWNLOAD)
        val gameFlow = FlowClassification(RelayProtocol.TIER_GAME, TrafficProfile.GAME)

        cache.put(k1, browserFlow, nowMs = 1_000L)
        cache.put(k2, downloadFlow, nowMs = 1_000L)
        assertEquals(browserFlow, cache.get(k1, nowMs = 15_000L)) // promotes k1 as MRU

        // Adding k3 evicts LRU entry (k2)
        cache.put(k3, gameFlow, nowMs = 16_000L)
        assertNull(cache.get(k2, nowMs = 16_500L))
        assertEquals(browserFlow, cache.get(k1, nowMs = 25_000L))

        // After TTL (30 s) expires, k1 returns null
        assertNull(cache.get(k1, nowMs = 32_000L))
    }

    @Test
    fun stage62AppContextDetectorSkipsSelfSwitchRemembersAppAndClearsOnLauncher() {
        // Switching from Chrome -> JITER dashboard -> SystemUI preserves Chrome
        val afterAltTabToJiter = AppContextDetector.resolveForegroundPackageFromEvents(
            resumedPackages = listOf(
                "com.android.chrome",
                "com.jiter.app.debug",
                "com.android.systemui",
            ),
            previousForeground = null,
            selfPackage = "com.jiter.app.debug",
            launcherPackage = "com.oppo.launcher",
        )
        assertEquals("com.android.chrome", afterAltTabToJiter)

        // Quiet poll (user stays in Chrome > 60 s with no new resume events) retains Chrome
        val duringQuietReading = AppContextDetector.resolveForegroundPackageFromEvents(
            resumedPackages = emptyList(),
            previousForeground = afterAltTabToJiter,
            selfPackage = "com.jiter.app.debug",
            launcherPackage = "com.oppo.launcher",
        )
        assertEquals("com.android.chrome", duringQuietReading)

        // Returning to Home launcher clears foreground app -> Standby
        val afterHomePress = AppContextDetector.resolveForegroundPackageFromEvents(
            resumedPackages = listOf("com.oppo.launcher"),
            previousForeground = duringQuietReading,
            selfPackage = "com.jiter.app.debug",
            launcherPackage = "com.oppo.launcher",
        )
        assertNull(afterHomePress)
    }

    @Test
    fun stage62ProfilePrecedenceFollowsForegroundAppAndUpgradesBrowserDownload() {
        val staleGamePkt = AutoProfileAssessment(
            profile = TrafficProfile.GAME,
            detectedFromPackets = true,
            concurrentStreaming = false,
            observedGoodputMbps = 1.2,
            uidVerified = true,
        )
        val chromeUsage = DetectedContext("com.android.chrome", TrafficProfile.BROWSER, hasUsagePermission = true)
        val youtubeUsage = DetectedContext("com.google.android.youtube", TrafficProfile.STREAMING, hasUsagePermission = true)
        val noUsage = DetectedContext(null, TrafficProfile.SAFE_BALANCED, hasUsagePermission = false)

        // 1. Manual override wins over everything
        val manual = JiterVpnService.resolveEffectiveProfile(TrafficProfile.DOWNLOAD, youtubeUsage, staleGamePkt)
        assertEquals(TrafficProfile.DOWNLOAD, manual.first)
        assertEquals("Manual", manual.second)

        // 2. Active foreground Chrome beats minimized background game packets
        val chromeWins = JiterVpnService.resolveEffectiveProfile(null, chromeUsage, staleGamePkt)
        assertEquals(TrafficProfile.BROWSER, chromeWins.first)
        assertEquals("App Usage", chromeWins.second)

        // 3. Heavy download inside Chrome upgrades BROWSER -> DOWNLOAD
        val heavyDlPkt = AutoProfileAssessment(
            profile = TrafficProfile.DOWNLOAD,
            detectedFromPackets = true,
            concurrentStreaming = false,
            observedGoodputMbps = 48.0,
            uidVerified = false,
        )
        val chromeDownload = JiterVpnService.resolveEffectiveProfile(null, chromeUsage, heavyDlPkt)
        assertEquals(TrafficProfile.DOWNLOAD, chromeDownload.first)

        // 4. Without Usage Access, packet assessment still drives GAME cleanly
        val packetFallback = JiterVpnService.resolveEffectiveProfile(null, noUsage, staleGamePkt)
        assertEquals(TrafficProfile.GAME, packetFallback.first)
        assertEquals("Packet UID", packetFallback.second)
    }

    @Test
    fun stage62UidFlowClassifierRecognizesBrowsersAndSocialApps() {
        val chrome = UidFlowClassifier.classifyAppFlow(
            category = ApplicationInfo.CATEGORY_UNDEFINED,
            isLegacyGameFlag = false,
            packages = arrayOf("com.android.chrome"),
        )
        assertEquals(TrafficProfile.BROWSER, chrome.appProfile)
        assertEquals(-1, chrome.qosTier)
        assertTrue(chrome.uidMatched)

        val whatsapp = UidFlowClassifier.classifyAppFlow(
            category = ApplicationInfo.CATEGORY_SOCIAL,
            isLegacyGameFlag = false,
            packages = arrayOf("com.whatsapp"),
        )
        assertEquals(TrafficProfile.SOCIAL, whatsapp.appProfile)
        assertEquals(-1, whatsapp.qosTier)
        assertTrue(whatsapp.uidMatched)
    }

    @Test
    fun stage63ScorerBandwidthSeparatesLinkCapacityFromIdleDemand() {
        // 1. OS link capacity unknown + light gaming/browsing/streaming demand -> null (neutral, never fake congestion!)
        assertNull(JiterVpnService.resolveScorerBandwidthMbps(null, 0.15))
        assertNull(JiterVpnService.resolveScorerBandwidthMbps(null, 3.0))
        // 2. Active high-speed transfer proves link capacity when OS capacity is unavailable
        assertEquals(48.0, requireNotNull(JiterVpnService.resolveScorerBandwidthMbps(null, 48.0)), 1e-6)
        // 3. Known Wi-Fi/4G link capacity is never pulled down by low idle app usage
        assertEquals(100.0, requireNotNull(JiterVpnService.resolveScorerBandwidthMbps(100.0, 0.15)), 1e-6)
        // 4. Faster measured download raises OS estimate upward
        assertEquals(62.5, requireNotNull(JiterVpnService.resolveScorerBandwidthMbps(25.0, 62.5)), 1e-6)

        // End-to-end verification: healthy 18 ms Wi-Fi stays GREEN across ALL profiles even during light app traffic
        val bwUnknown = JiterVpnService.resolveScorerBandwidthMbps(null, 0.15)
        val bwWifi = JiterVpnService.resolveScorerBandwidthMbps(100.0, 0.15)
        for (profile in TrafficProfile.entries) {
            val s1 = LinearCostScorer.evaluate(18.0, 2.0, 0.0, 1.0, bwUnknown, profile, 20)
            val s2 = LinearCostScorer.evaluate(18.0, 2.0, 0.0, 1.0, bwWifi, profile, 20)
            assertTrue("Expected GREEN score (>=85) for $profile with null bw, got ${s1.scoreQ}", s1.scoreQ >= 85.0)
            assertTrue("Expected GREEN score (>=85) for $profile with 100 Mbps Wi-Fi, got ${s2.scoreQ}", s2.scoreQ >= 85.0)
            assertTrue("No false veto expected for $profile", s1.vetoReasons.isEmpty() && s2.vetoReasons.isEmpty())
        }

        // Genuinely weak 0.8 Mbps cellular link still triggers accurate degradation for GAME / STREAMING
        val weakBw = JiterVpnService.resolveScorerBandwidthMbps(0.8, 0.2)
        val weakGame = LinearCostScorer.evaluate(95.0, 18.0, 0.0, 20.0, weakBw, TrafficProfile.GAME, 20)
        assertTrue("Expected degraded score (<=45) on 0.8 Mbps weak link, got ${weakGame.scoreQ}", weakGame.scoreQ <= 45.0)
    }

    @Test
    fun stage63LossWindowResistsSingleProbeBlipButCatchesRealLoss() {
        assertEquals(0.0, NetworkMonitor.computeWindowLossPct(listOf(true, true, true)), 1e-6)
        // Single isolated hiccup on probe #2 (or in full 25 window) stays at 4.0% (< 5.0% hard-veto cliff)
        assertEquals(4.0, NetworkMonitor.computeWindowLossPct(listOf(true, false), 25), 1e-6)
        val fullWindowOneDrop = List(24) { true } + listOf(false)
        assertEquals(4.0, NetworkMonitor.computeWindowLossPct(fullWindowOneDrop, 25), 1e-6)
        // Two genuine drops in 25 -> 8.0% (>= 5.0% hard veto trips immediately!)
        val fullWindowTwoDrops = List(23) { true } + listOf(false, false)
        assertEquals(8.0, NetworkMonitor.computeWindowLossPct(fullWindowTwoDrops, 25), 1e-6)
        // Two consecutive drops at startup -> 100% caught immediately
        assertEquals(100.0, NetworkMonitor.computeWindowLossPct(listOf(false, false), 25), 1e-6)
    }

    @Test
    fun stage63BaselineRecalibrationAdaptsToSteadyRouteShiftWithoutMaskingBloat() {
        // Calm ISP/4G tower shift: steady 42 ms (min 40 ms over 35 s), jitter 2 ms, 0% loss -> recalibrate
        assertTrue(
            JiterVpnService.shouldRecalibrateSteadyBaseline(
                bloatMs = 18.0,
                srttMs = 42.0,
                jitterMs = 2.0,
                lossPct = 0.0,
                steadyStreak = 15,
                windowSpanMs = 35_000L,
                windowMinRttMs = 40.0,
            ),
        )
        // Active jittery bufferbloat -> MUST NOT recalibrate
        assertFalse(
            JiterVpnService.shouldRecalibrateSteadyBaseline(
                bloatMs = 45.0,
                srttMs = 70.0,
                jitterMs = 14.0,
                lossPct = 0.0,
                steadyStreak = 0,
                windowSpanMs = 60_000L,
                windowMinRttMs = 25.0,
            ),
        )
        // Wide window spread (download bloat just started while earlier probes were 24 ms) -> MUST NOT recalibrate
        assertFalse(
            JiterVpnService.shouldRecalibrateSteadyBaseline(
                bloatMs = 30.0,
                srttMs = 54.0,
                jitterMs = 3.0,
                lossPct = 0.0,
                steadyStreak = 15,
                windowSpanMs = 60_000L,
                windowMinRttMs = 24.0,
            ),
        )
    }

    @Test
    fun stage63AntiFalseGameIgnoresSystemUidsAndUtilityUdpPorts() {
        // System daemon UIDs (primary user & work profile) must be rejected
        assertTrue(UidFlowClassifier.isSystemUid(0))
        assertTrue(UidFlowClassifier.isSystemUid(1000))
        assertTrue(UidFlowClassifier.isSystemUid(1051))
        assertTrue(UidFlowClassifier.isSystemUid(101_000))
        // Normal user-installed apps (primary user & work profile) must be accepted
        assertFalse(UidFlowClassifier.isSystemUid(10_123))
        assertFalse(UidFlowClassifier.isSystemUid(110_123))

        // Sustained mDNS, SSDP, NTP, VoWiFi, and STUN/WebRTC UDP packets must NEVER trigger GAME
        val detector = TrafficAutoProfileDetector()
        val utilityPorts = intArrayOf(123, 500, 1900, 3478, 3479, 4500, 5349, 5353, 19302)
        var nowMs = 1_000L
        for (port in utilityPorts) {
            for (i in 0 until 25) {
                detector.recordPacket(
                    tier = RelayProtocol.TIER_GAME,
                    byteLength = 96,
                    uidMatched = false,
                    nowMs = nowMs + i * 10L,
                    protocol = 17,
                    dstPort = port,
                    isControlPacket = false,
                )
            }
            nowMs += 300L
        }
        val assessed = detector.evaluate(nowMs)
        assertEquals(TrafficProfile.SAFE_BALANCED, assessed.profile)
        assertFalse(assessed.detectedFromPackets)
    }

    @Test
    fun stage64ReusableSessionCipherBurstAndTamperRecovery() {
        val pskKey = RelayCrypto.derivePskKey("jiter-stage64-burst-test")
        val ecdhShared = ByteArray(32) { (it + 7).toByte() }
        val cNonce = ByteArray(16) { 0x1A }
        val sNonce = ByteArray(16) { 0x2B }
        val sid = 0x7711_2233
        val keys = RelayCrypto.deriveSessionKeys(ecdhShared, pskKey, cNonce, sNonce, sid)
        val client = SessionCipher.forClient(keys)
        val server = SessionCipher.forServer(keys)

        // Burst 250 consecutive packets reusing cached JCA Cipher instances on both directions
        for (seq in 1..250) {
            val payload = ByteArray(1200) { idx -> ((seq + idx) and 0xFF).toByte() }
            val aad = WireHeader(
                msgType = RelayProtocol.MSG_DATA_PLAIN,
                trafficTier = RelayProtocol.TIER_STREAMING,
                flags = RelayProtocol.FLAG_ENCRYPTED,
                sessionId = sid,
                sequence = seq,
                payloadLen = payload.size + RelayCrypto.AEAD_TAG_BYTES,
                pacerQ8 = 255,
                fecMode = 0,
            ).pack()
            val ct = client.encrypt(sid, seq, aad, payload)
            assertNotNull("encrypt seq=$seq", ct)
            val pt = server.decryptAndCheckReplay(sid, seq, aad, ct!!)
            assertNotNull("decrypt seq=$seq", pt)
            assertArrayEquals(payload, pt)
        }

        // Tampered AAD on seq=251 must fail, then legitimate packet for seq=251 must still succeed
        val payload251 = "JITER_RECOVER_AFTER_BAD_TAG".toByteArray(Charsets.UTF_8)
        val goodAad = WireHeader(
            msgType = RelayProtocol.MSG_DATA_PLAIN,
            trafficTier = RelayProtocol.TIER_GAME,
            flags = RelayProtocol.FLAG_ENCRYPTED,
            sessionId = sid,
            sequence = 251,
            payloadLen = payload251.size + RelayCrypto.AEAD_TAG_BYTES,
            pacerQ8 = 255,
            fecMode = 0,
        ).pack()
        val ct251 = client.encrypt(sid, 251, goodAad, payload251)!!
        val badAad = goodAad.copyOf().apply { this[14] = (this[14].toInt() xor 0xFF).toByte() }
        assertNull(server.decryptAndCheckReplay(sid, 251, badAad, ct251))
        val recovered = server.decryptAndCheckReplay(sid, 251, goodAad, ct251)
        assertNotNull(recovered)
        assertArrayEquals(payload251, recovered)
        // Replay of seq=251 must now be rejected
        assertNull(server.decryptAndCheckReplay(sid, 251, goodAad, ct251))
    }

    @Test
    fun stage64FecSkipsTcpAckAndDnsWhileKeepingGameUdp() {
        // IPv4 TCP ACK (52 bytes) -> NOT FEC eligible
        val tcpAck = ByteArray(52).apply {
            this[0] = 0x45
            this[2] = 0
            this[3] = 52
            this[9] = 6 // TCP
            this[20] = 0xC3.toByte(); this[21] = 0x50 // src 50000
            this[22] = 0x01; this[23] = 0xBB.toByte() // dst 443
        }
        assertFalse(RelayTunnelClient.isFecEligibleGamePacket(tcpAck, tcpAck.size))

        // IPv4 DNS query (UDP/53) -> NOT FEC eligible
        val dnsQuery = ByteArray(64).apply {
            this[0] = 0x45
            this[2] = 0
            this[3] = 64
            this[9] = 17 // UDP
            this[20] = 0xD4.toByte(); this[21] = 0x31
            this[22] = 0; this[23] = 53
        }
        assertFalse(RelayTunnelClient.isFecEligibleGamePacket(dnsQuery, dnsQuery.size))

        // Real IPv4 UDP game packet (e.g. MLBB UDP/5000) -> FEC eligible
        val gameUdp = ByteArray(96).apply {
            this[0] = 0x45
            this[2] = 0
            this[3] = 96
            this[9] = 17 // UDP
            this[20] = 0x9C.toByte(); this[21] = 0x40
            this[22] = 0x13; this[23] = 0x88.toByte() // dst 5000
        }
        assertTrue(RelayTunnelClient.isFecEligibleGamePacket(gameUdp, gameUdp.size))

        // Synthetic non-IPv4 test payload -> FEC eligible
        val raw = "ENCRYPTED_GAME_FRAME_0".toByteArray(Charsets.UTF_8)
        assertTrue(RelayTunnelClient.isFecEligibleGamePacket(raw, raw.size))
    }

    @Test
    fun stage65ZeroAllocEncryptDecryptIntoAndOutOfOrder500Packets() {
        val pskKey = RelayCrypto.derivePskKey("jiter-stage65-zero-alloc")
        val ecdhShared = ByteArray(32) { (it + 11).toByte() }
        val cNonce = ByteArray(16) { 0x3C }
        val sNonce = ByteArray(16) { 0x4D }
        val sid = 0x4455_6677
        val keys = RelayCrypto.deriveSessionKeys(ecdhShared, pskKey, cNonce, sNonce, sid)
        val client = SessionCipher.forClient(keys)
        val server = SessionCipher.forServer(keys)

        val wireBuf = ByteArray(2048)
        val plainOut = ByteArray(2048)

        // Deliver seq=500 first, then seq=499..1 out of order (all must pass 2048-packet window!)
        val msg500 = "PACKET_500_FIRST".toByteArray(Charsets.UTF_8)
        RelayProtocol.packHeaderInto(
            out = wireBuf,
            off = 0,
            msgType = RelayProtocol.MSG_DATA_PLAIN,
            trafficTier = RelayProtocol.TIER_STREAMING,
            flags = RelayProtocol.FLAG_ENCRYPTED,
            sessionId = sid,
            sequence = 500,
            payloadLen = msg500.size + RelayCrypto.AEAD_TAG_BYTES,
            pacerQ8 = 255,
            fecMode = 0,
        )
        val ct500Len = client.encryptInto(
            sid, 500, wireBuf, 0, RelayProtocol.WIRE_HEADER_BYTES,
            msg500, 0, msg500.size, wireBuf, RelayProtocol.WIRE_HEADER_BYTES,
        )
        assertEquals(msg500.size + RelayCrypto.AEAD_TAG_BYTES, ct500Len)
        val pt500Len = server.decryptIntoAndCheckReplay(
            sid, 500, wireBuf, 0, RelayProtocol.WIRE_HEADER_BYTES,
            wireBuf, RelayProtocol.WIRE_HEADER_BYTES, ct500Len, plainOut, 0,
        )
        assertEquals(msg500.size, pt500Len)
        assertArrayEquals(msg500, plainOut.copyOf(pt500Len))

        for (seq in 499 downTo 1) {
            val payload = ByteArray(64) { idx -> ((seq + idx) and 0xFF).toByte() }
            RelayProtocol.packHeaderInto(
                out = wireBuf,
                off = 0,
                msgType = RelayProtocol.MSG_DATA_PLAIN,
                trafficTier = RelayProtocol.TIER_STREAMING,
                flags = RelayProtocol.FLAG_ENCRYPTED,
                sessionId = sid,
                sequence = seq,
                payloadLen = payload.size + RelayCrypto.AEAD_TAG_BYTES,
                pacerQ8 = 255,
                fecMode = 0,
            )
            val ctLen = client.encryptInto(
                sid, seq, wireBuf, 0, RelayProtocol.WIRE_HEADER_BYTES,
                payload, 0, payload.size, wireBuf, RelayProtocol.WIRE_HEADER_BYTES,
            )
            assertEquals(payload.size + RelayCrypto.AEAD_TAG_BYTES, ctLen)
            val ptLen = server.decryptIntoAndCheckReplay(
                sid, seq, wireBuf, 0, RelayProtocol.WIRE_HEADER_BYTES,
                wireBuf, RelayProtocol.WIRE_HEADER_BYTES, ctLen, plainOut, 0,
            )
            assertEquals("seq=$seq should pass 2048-pkt replay window", payload.size, ptLen)
            assertArrayEquals(payload, plainOut.copyOf(ptLen))
            // Exact duplicate must still be dropped
            assertEquals(
                -1,
                server.decryptIntoAndCheckReplay(
                    sid, seq, wireBuf, 0, RelayProtocol.WIRE_HEADER_BYTES,
                    wireBuf, RelayProtocol.WIRE_HEADER_BYTES, ctLen, plainOut, 0,
                ),
            )
        }
        client.close()
        server.close()
    }

    // ------------------------------------------------------------------------
    // Stage 6.6: Smart Hybrid Routing (Patches 1..5 + Simulation Guardrails)
    // ------------------------------------------------------------------------

    @Test
    fun stage66Patch5ProbeRespExtended28ByteAndLegacy24ByteBackwardCompat() {
        // Legacy 24-byte PROBE_RESP -> relayEgressRttUs defaults to 0
        val legacy = ByteArray(RelayProtocol.PROBE_RESP_BYTES)
        RelayProtocol.putU64(legacy, 0, 123_456L)
        RelayProtocol.putU32(legacy, 8, 250)
        RelayProtocol.putU32(legacy, 12, 4_000)
        RelayProtocol.putU32(legacy, 16, 9)
        RelayProtocol.putU16(legacy, 20, 200)
        RelayProtocol.putU16(legacy, 22, 1)

        val unpackedLegacy = ProbeRespPayload.unpack(legacy, 0, legacy.size)
        assertNotNull(unpackedLegacy)
        assertEquals(123_456L, unpackedLegacy!!.echoTxUs)
        assertEquals(0L, unpackedLegacy.relayEgressRttUs)
        assertEquals(0.0, unpackedLegacy.relayEgressRttMs, 1e-6)

        // Stage 6.6 28-byte PROBE_RESP -> carries second-leg egress_rtt_us (15.4 ms = 15400 us)
        val ext = ByteArray(RelayProtocol.PROBE_RESP_EXTENDED_BYTES)
        System.arraycopy(legacy, 0, ext, 0, legacy.size)
        RelayProtocol.putU32(ext, 24, 15_400)

        val unpackedExt = ProbeRespPayload.unpack(ext, 0, ext.size)
        assertNotNull(unpackedExt)
        assertEquals(15_400L, unpackedExt!!.relayEgressRttUs)
        assertEquals(15.4, unpackedExt.relayEgressRttMs, 1e-6)
    }

    @Test
    fun stage66Patch2StartupProbeBeforeCommitSelectsOptimalRouteAndHonorsPrivacy() {
        val arbiter = HybridRouteArbiter()

        // S1: Wi-Fi Native 22 ms vs SurferCloud 2-hop 62.4 ms -> must commit NATIVE (Local Shaper)
        val s1 = arbiter.decideStartupRoute(
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            profile = TrafficProfile.SAFE_BALANCED,
            nativeMetrics = RouteMetrics(srttMs = 22.0, jitterMs = 3.0, lossPct = 0.0, bufferbloatMs = 1.0),
            relayMetrics = RouteMetrics(srttMs = 62.4, jitterMs = 8.0, lossPct = 0.0, bufferbloatMs = 2.0),
            relayAvailable = true,
            nativeBandwidthMbps = 50.0,
        )
        assertEquals(RouteChoice.NATIVE, s1.chosenRoute)

        // S5: Local IIX Jakarta VPS (10 ms) vs Native ISP (35 ms) -> must commit RELAY immediately
        val s5 = arbiter.decideStartupRoute(
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            profile = TrafficProfile.GAME,
            nativeMetrics = RouteMetrics(srttMs = 35.0, jitterMs = 4.0, lossPct = 0.0, bufferbloatMs = 2.0),
            relayMetrics = RouteMetrics(srttMs = 10.0, jitterMs = 1.0, lossPct = 0.0, bufferbloatMs = 0.5),
            relayAvailable = true,
            nativeBandwidthMbps = 50.0,
        )
        assertEquals(RouteChoice.RELAY, s5.chosenRoute)

        // S4b (Second-Leg Trap): Native 65 ms vs Relay 2-hop 73 ms (18 + 55) -> must stay NATIVE
        val s4b = arbiter.decideStartupRoute(
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            profile = TrafficProfile.GAME,
            nativeMetrics = RouteMetrics(srttMs = 65.0, jitterMs = 2.0, lossPct = 0.0, bufferbloatMs = 1.0),
            relayMetrics = RouteMetrics(srttMs = 73.0, jitterMs = 2.0, lossPct = 0.0, bufferbloatMs = 1.0),
            relayAvailable = true,
            nativeBandwidthMbps = 50.0,
        )
        assertEquals(RouteChoice.NATIVE, s4b.chosenRoute)

        // S8: Explicit Full Internet Tunnel / Privacy policy ALWAYS commits RELAY
        val s8Full = arbiter.decideStartupRoute(
            tunnelScope = TunnelScope.FULL_INTERNET_TUNNEL,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            profile = TrafficProfile.GAME,
            nativeMetrics = RouteMetrics(srttMs = 15.0, jitterMs = 1.0, lossPct = 0.0, bufferbloatMs = 0.0),
            relayMetrics = RouteMetrics(srttMs = 62.4, jitterMs = 5.0, lossPct = 0.0, bufferbloatMs = 2.0),
            relayAvailable = true,
            nativeBandwidthMbps = 50.0,
        )
        assertEquals(RouteChoice.RELAY, s8Full.chosenRoute)

        val s8Privacy = arbiter.decideStartupRoute(
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.PRIVACY_ALWAYS_TUNNEL,
            profile = TrafficProfile.GAME,
            nativeMetrics = RouteMetrics(srttMs = 15.0, jitterMs = 1.0, lossPct = 0.0, bufferbloatMs = 0.0),
            relayMetrics = RouteMetrics(srttMs = 62.4, jitterMs = 5.0, lossPct = 0.0, bufferbloatMs = 2.0),
            relayAvailable = true,
            nativeBandwidthMbps = 50.0,
        )
        assertEquals(RouteChoice.RELAY, s8Privacy.chosenRoute)
    }

    @Test
    fun stage66Patch1Patch3Patch4HotSwitchRescuesCongestionBlocksBlipsAndRecoversPostMatch() {
        val arbiter = HybridRouteArbiter()
        arbiter.reset(initialRoute = RouteChoice.NATIVE, nowMs = 0L)

        val healthyRelay = RouteMetrics(srttMs = 62.0, jitterMs = 4.0, lossPct = 0.0, bufferbloatMs = 1.0)

        // S3: Single isolated blip (recentFailures == 1) even with 8% stale rolling loss must NOT flap GAME!
        for (tick in 1..5) {
            val d = arbiter.evaluateHotSwitch(
                nowMs = 30_000L + tick * 2_000L,
                tunnelScope = TunnelScope.HYBRID_AUTO,
                routingMode = RoutingMode.HYBRID_ADAPTIVE,
                failurePolicy = FailurePolicy.FAIL_OPEN,
                profile = TrafficProfile.GAME,
                nativeMetrics = RouteMetrics(srttMs = 24.0, jitterMs = 3.0, lossPct = 8.0, bufferbloatMs = 1.0),
                nativeRecentFailures = 1,
                relayMetrics = healthyRelay,
                relayReachable = true,
                relayRecentFailures = 0,
                nativeBandwidthMbps = 50.0,
            )
            assertFalse("Single isolated blip must NEVER flap active MLBB match", d.shouldHotSwitch)
        }

        // S7: Active bulk DOWNLOAD with mild bloat (55 ms, 0% loss) must NOT disrupt TCP transfer
        for (tick in 1..4) {
            val d = arbiter.evaluateHotSwitch(
                nowMs = 45_000L + tick * 2_000L,
                tunnelScope = TunnelScope.HYBRID_AUTO,
                routingMode = RoutingMode.HYBRID_ADAPTIVE,
                failurePolicy = FailurePolicy.FAIL_OPEN,
                profile = TrafficProfile.DOWNLOAD,
                nativeMetrics = RouteMetrics(srttMs = 55.0, jitterMs = 5.0, lossPct = 0.0, bufferbloatMs = 30.0),
                nativeRecentFailures = 0,
                relayMetrics = RouteMetrics(srttMs = 12.0, jitterMs = 1.0, lossPct = 0.0, bufferbloatMs = 0.0),
                relayReachable = true,
                relayRecentFailures = 0,
                nativeBandwidthMbps = 50.0,
            )
            assertFalse("Healthy active DOWNLOAD must not hot-switch", d.shouldHotSwitch)
        }

        // S2a: Native ISP explodes during GAME (145 ms, jitter 30 ms, 12% loss, 2 recent drops)
        // Must require 3 consecutive confirmation ticks, then rescue to RELAY!
        val explodedNative = RouteMetrics(srttMs = 145.0, jitterMs = 30.0, lossPct = 12.0, bufferbloatMs = 95.0)
        val t1 = arbiter.evaluateHotSwitch(
            nowMs = 60_000L,
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            failurePolicy = FailurePolicy.FAIL_OPEN,
            profile = TrafficProfile.GAME,
            nativeMetrics = explodedNative,
            nativeRecentFailures = 2,
            relayMetrics = healthyRelay,
            relayReachable = true,
            relayRecentFailures = 0,
            nativeBandwidthMbps = 8.0,
        )
        val t2 = arbiter.evaluateHotSwitch(
            nowMs = 62_000L,
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            failurePolicy = FailurePolicy.FAIL_OPEN,
            profile = TrafficProfile.GAME,
            nativeMetrics = explodedNative,
            nativeRecentFailures = 2,
            relayMetrics = healthyRelay,
            relayReachable = true,
            relayRecentFailures = 0,
            nativeBandwidthMbps = 8.0,
        )
        val t3 = arbiter.evaluateHotSwitch(
            nowMs = 64_000L,
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            failurePolicy = FailurePolicy.FAIL_OPEN,
            profile = TrafficProfile.GAME,
            nativeMetrics = explodedNative,
            nativeRecentFailures = 2,
            relayMetrics = healthyRelay,
            relayReachable = true,
            relayRecentFailures = 0,
            nativeBandwidthMbps = 8.0,
        )
        assertFalse(t1.shouldHotSwitch)
        assertFalse(t2.shouldHotSwitch)
        assertTrue("3rd consecutive tick must rescue lagging GAME to RELAY", t3.shouldHotSwitch)
        assertEquals(RouteChoice.RELAY, t3.targetRoute)
        arbiter.confirmSwitchApplied(RouteChoice.RELAY, 64_000L)

        // S2b: Native recovers to 20 ms while GAME match is still ongoing & Relay is GREEN -> MUST HOLD!
        val recoveredNative = RouteMetrics(srttMs = 20.0, jitterMs = 2.0, lossPct = 0.0, bufferbloatMs = 0.5)
        for (tick in 1..4) {
            val hold = arbiter.evaluateHotSwitch(
                nowMs = 95_000L + tick * 2_000L,
                tunnelScope = TunnelScope.HYBRID_AUTO,
                routingMode = RoutingMode.HYBRID_ADAPTIVE,
                failurePolicy = FailurePolicy.FAIL_OPEN,
                profile = TrafficProfile.GAME,
                nativeMetrics = recoveredNative,
                nativeRecentFailures = 0,
                relayMetrics = healthyRelay,
                relayReachable = true,
                relayRecentFailures = 0,
                nativeBandwidthMbps = 50.0,
            )
            assertFalse("Game GREEN lock must protect ongoing match on healthy Relay", hold.shouldHotSwitch)
        }

        // S2c: User exits GAME -> SAFE_BALANCED -> asymmetric +6 pt return hysteresis switches back to NATIVE!
        var switchedBack = false
        for (tick in 1..3) {
            val back = arbiter.evaluateHotSwitch(
                nowMs = 110_000L + tick * 2_000L,
                tunnelScope = TunnelScope.HYBRID_AUTO,
                routingMode = RoutingMode.HYBRID_ADAPTIVE,
                failurePolicy = FailurePolicy.FAIL_OPEN,
                profile = TrafficProfile.SAFE_BALANCED,
                nativeMetrics = recoveredNative,
                nativeRecentFailures = 0,
                relayMetrics = healthyRelay,
                relayReachable = true,
                relayRecentFailures = 0,
                nativeBandwidthMbps = 50.0,
            )
            if (tick < 3) {
                assertFalse(back.shouldHotSwitch)
            } else {
                switchedBack = back.shouldHotSwitch && back.targetRoute == RouteChoice.NATIVE
            }
        }
        assertTrue("Post-match SAFE_BALANCED must return cleanly to faster 20 ms Native", switchedBack)
        arbiter.confirmSwitchApplied(RouteChoice.NATIVE, 116_000L)
        assertEquals(2, arbiter.switchCount)

        // Emergency blackhole failover: if on RELAY and Relay dies under FAIL_OPEN -> immediate failover
        arbiter.reset(initialRoute = RouteChoice.RELAY, nowMs = 200_000L)
        val failover = arbiter.evaluateHotSwitch(
            nowMs = 202_000L, // even inside cooldown!
            tunnelScope = TunnelScope.HYBRID_AUTO,
            routingMode = RoutingMode.HYBRID_ADAPTIVE,
            failurePolicy = FailurePolicy.FAIL_OPEN,
            profile = TrafficProfile.GAME,
            nativeMetrics = recoveredNative,
            nativeRecentFailures = 0,
            relayMetrics = null,
            relayReachable = false,
            relayRecentFailures = 3,
            nativeBandwidthMbps = 50.0,
        )
        assertTrue("Dead Relay under FAIL_OPEN must immediately rescue to NATIVE", failover.shouldHotSwitch)
        assertEquals(RouteChoice.NATIVE, failover.targetRoute)
    }

    @Test
    fun stage66RelayTunnelClientSumsSecondLegAndToleratesSingleProbeDrop() {
        val serverSock = DatagramSocket(0)
        serverSock.soTimeout = 100
        val stopServer = AtomicBoolean(false)
        val dropNextProbe = AtomicBoolean(false)

        val serverThread = Thread {
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            var txSeq = 1
            while (!stopServer.get() && !serverSock.isClosed) {
                try {
                    pkt.length = buf.size
                    serverSock.receive(pkt)
                    val hdr = WireHeader.unpack(buf, pkt.length) ?: continue
                    val pOff = RelayProtocol.WIRE_HEADER_BYTES
                    when (hdr.msgType) {
                        RelayProtocol.MSG_HELLO_REQ -> {
                            val ack = ByteArray(RelayProtocol.HELLO_ACK_BYTES)
                            RelayProtocol.putU16(ack, 0, 1280)
                            RelayProtocol.putU16(
                                ack,
                                2,
                                RelayProtocol.RELAY_CAP_XOR_FEC or RelayProtocol.RELAY_CAP_EGRESS_PROBE,
                            )
                            val tag = "JKT-L2".toByteArray(Charsets.UTF_8)
                            System.arraycopy(tag, 0, ack, 4, tag.size)
                            val resp = WireHeader(
                                msgType = RelayProtocol.MSG_HELLO_ACK,
                                trafficTier = RelayProtocol.TIER_GAME,
                                flags = 0,
                                sessionId = hdr.sessionId,
                                sequence = txSeq++,
                                payloadLen = ack.size,
                                pacerQ8 = 255,
                                fecMode = 0,
                            ).frameBytes(ack)
                            serverSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        }
                        RelayProtocol.MSG_PROBE_REQ -> {
                            if (dropNextProbe.get()) {
                                // Simulate UDP drop on both retry attempts
                                continue
                            }
                            val echoUs = RelayProtocol.getU64(buf, pOff)
                            val respPayload = ByteArray(RelayProtocol.PROBE_RESP_EXTENDED_BYTES)
                            RelayProtocol.putU64(respPayload, 0, echoUs)
                            RelayProtocol.putU32(respPayload, 8, 0)
                            RelayProtocol.putU32(respPayload, 12, 500)
                            RelayProtocol.putU32(respPayload, 16, 0)
                            RelayProtocol.putU16(respPayload, 20, 255)
                            RelayProtocol.putU16(respPayload, 22, 0)
                            RelayProtocol.putU32(respPayload, 24, 15_400) // 15.4 ms second leg!
                            val resp = WireHeader(
                                msgType = RelayProtocol.MSG_PROBE_RESP,
                                trafficTier = RelayProtocol.TIER_GAME,
                                flags = 0,
                                sessionId = hdr.sessionId,
                                sequence = txSeq++,
                                payloadLen = respPayload.size,
                                pacerQ8 = 255,
                                fecMode = 0,
                            ).frameBytes(respPayload)
                            serverSock.send(DatagramPacket(resp, resp.size, pkt.address, pkt.port))
                        }
                    }
                } catch (_: Exception) {
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val client = RelayTunnelClient(onDownlinkPacket = {})
            val cfg = BackendConfig(
                relayHost = "127.0.0.1",
                relayPort = serverSock.localPort,
                relayPsk = "",
            )
            assertTrue(client.connect(cfg, TrafficProfile.GAME) { true })

            // Patch 5: probeRelay must add 15.4 ms second leg onto Leg 1 RTT
            val p1 = client.probeRelay(TrafficProfile.GAME, FecMode.OFF, 1.0)
            assertTrue(p1.reachable)
            assertNotNull(p1.leg1RttMs)
            assertNotNull(p1.leg2EgressRttMs)
            assertEquals(15.4, p1.leg2EgressRttMs!!, 1e-3)
            assertTrue("Total 2-hop RTT must include 15.4 ms second leg", p1.rttMs!! >= 15.4)
            assertTrue("RouteMetrics SRTT must reflect 2-hop RTT", p1.routeMetrics!!.srttMs >= 15.4)

            // Patch 4: 1 full probe timeout cycle must NOT falsely mark Relay disconnected!
            dropNextProbe.set(true)
            val miss1 = client.probeRelay(TrafficProfile.GAME, FecMode.OFF, 1.0)
            assertTrue("Single probe drop must keep session reachable (grace of 3 misses)", miss1.reachable)
            assertTrue(client.isConnected)
            assertEquals(1, miss1.recentFailures)

            // Recovery clears consecutive failures cleanly
            dropNextProbe.set(false)
            val p2 = client.probeRelay(TrafficProfile.GAME, FecMode.OFF, 1.0)
            assertTrue(p2.reachable)
            assertTrue(client.isConnected)

            client.disconnect(sendGoodbye = false)
        } finally {
            stopServer.set(true)
            serverSock.close()
            serverThread.join(1_000L)
        }
    }
}
