package com.jiter.app.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import androidx.core.app.ServiceCompat
import com.jiter.app.BuildConfig
import com.jiter.app.bridge.EngineAdapter
import com.jiter.app.bridge.NativeEngineBridge
import com.jiter.app.bridge.PhysicalRouteSelectorBridge
import com.jiter.app.bridge.PhysicalRouteSelection
import com.jiter.app.config.BackendConfig
import com.jiter.app.config.BackendConfigStore
import com.jiter.app.config.FailurePolicy
import com.jiter.app.config.FecPolicy
import com.jiter.app.config.RoutingMode
import com.jiter.app.config.TunnelScope
import com.jiter.app.context.AppContextDetector
import com.jiter.app.context.AutoProfileAssessment
import com.jiter.app.context.DetectedContext
import com.jiter.app.context.TrafficAutoProfileDetector
import com.jiter.app.context.UidFlowClassifier
import com.jiter.app.engine.BitwiseEwmaEstimator
import com.jiter.app.engine.FecMode
import com.jiter.app.engine.HybridRouteArbiter
import com.jiter.app.engine.QualityState
import com.jiter.app.engine.RouteChoice
import com.jiter.app.engine.RouteMetrics
import com.jiter.app.engine.SessionSnapshot
import com.jiter.app.engine.SessionState
import com.jiter.app.engine.TrafficProfile
import com.jiter.app.local.LocalTcpNativeBridge
import com.jiter.app.local.LocalTrafficShaper
import com.jiter.app.network.NetworkDiscovery
import com.jiter.app.network.NetworkMonitor
import com.jiter.app.network.PhysicalNetworkProbe
import com.jiter.app.network.PhysicalRouteProbeSnapshot
import com.jiter.app.notification.StatusNotification
import com.jiter.app.relay.ControlPlaneClient
import com.jiter.app.relay.RelayProtocol
import com.jiter.app.relay.RelayTunnelClient
import com.jiter.app.state.SessionStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Single merged VpnService + Foreground Service owning:
 *  - Stage 6 Hybrid Auto-Selection:
 *      Mode A — Full AEAD Relay (`0.0.0.0/0` + DNS + IPv6 shield + ChaCha20-Poly1305 + XOR FEC)
 *               when a healthy Control Plane or manual Relay VPS is available.
 *      Mode B — Local Traffic Shaper (`0.0.0.0/0` + Native Rust `smoltcp` TCP + Non-blocking UDP
 *               NAT + DNS Tier-0 Fast-Path + TCP Background Pacer) with zero VPS required!
 *  - Stage 5 Packet-Driven Auto-Profile Engine (Android OS Category UID + TUN traffic flow)
 *  - Live IPv4 data-plane pump (UID classifier -> C IPv4 parser -> C++ slab Pool/Scheduler)
 *  - Network sensing and Rust/C++/C/Kotlin closed-loop adaptive controller
 */
class JiterVpnService : VpnService() {

    private enum class ActiveTunMode {
        DIAGNOSTIC,
        LOCAL_SHAPER,
        FULL_AEAD_RELAY,
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var statusNotification: StatusNotification
    private lateinit var networkMonitor: NetworkMonitor
    private lateinit var networkDiscovery: NetworkDiscovery
    private val physicalNetworkProbe = PhysicalNetworkProbe()
    private val physicalProbeSnapshots = ConcurrentHashMap<Long, PhysicalRouteProbeSnapshot>()
    @Volatile
    private var physicalRouteSelector: PhysicalRouteSelectorBridge? = null
    @Volatile
    private var lastPhysicalRouteSelection: PhysicalRouteSelection? = null
    private val physicalProbeGeneration = AtomicLong(0L)
    private var physicalProbeJob: Job? = null
    private lateinit var appContextDetector: AppContextDetector
    private lateinit var uidFlowClassifier: UidFlowClassifier
    private lateinit var trafficAutoProfileDetector: TrafficAutoProfileDetector
    private lateinit var relayClient: RelayTunnelClient
    private lateinit var localShaper: LocalTrafficShaper

    private val engineLock = Any()
    private val tunWriteLock = Any()

    private var engineAdapter: EngineAdapter? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunOutStream: FileOutputStream? = null

    private var sessionJob: Job? = null
    @Volatile
    private var tunPumpThread: Thread? = null
    @Volatile
    private var relayTxThread: Thread? = null
    private val relayTxWakeLock = Object()
    private var relayTxPending: Boolean = false

    private val relayReconnectNeeded = AtomicBoolean(false)
    private val baselineResetRequested = AtomicBoolean(false)
    private val localTunTxCount = AtomicLong(0L)
    private val rttHistoryLock = Any()
    private val rttHistoryWindow = ArrayDeque<Double>(64)
    private val hybridArbiter = HybridRouteArbiter()

    @Volatile
    private var isRunning: Boolean = false

    @Volatile
    private var fullInternetTunnelActive: Boolean = false

    @Volatile
    private var localShaperActive: Boolean = false

    @Volatile
    private var relayStandbyEnabled: Boolean = false

    @Volatile
    private var controlPlaneActive: Boolean = false

    @Volatile
    private var activeTunnelIp: String = DEFAULT_TUN_IPV4

    @Volatile
    private var manualProfileOverride: TrafficProfile? = null

    @Volatile
    private var activeConfig: BackendConfig = BackendConfig()

    @Volatile
    private var currentFecMode: FecMode = FecMode.OFF

    @Volatile
    private var currentBgPacerRatio: Double = 1.0

    @Volatile
    private var relayConnectDiag: String? = null

    // Single-threaded accumulators owned exclusively by `jiter-relay-rx` to batch downlink
    // activity updates (cuts SystemClock + TrafficAutoProfileDetector lock overhead 16x).
    private var rxStatBatchCount: Int = 0
    private val rxStatTcpBytesByTier = IntArray(3)
    private val rxStatUdpBytesByTier = IntArray(3)

    override fun onCreate() {
        super.onCreate()
        activeConfig = BackendConfigStore.ensureLoaded(this)
        statusNotification = StatusNotification(this).apply { ensureChannel() }
        networkMonitor = NetworkMonitor(
            context = this,
            initialProbeHost = activeConfig.probeHost,
            initialProbePort = activeConfig.probePort,
        )
        networkDiscovery = NetworkDiscovery(
            getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager,
        )
        appContextDetector = AppContextDetector(this)
        uidFlowClassifier = UidFlowClassifier(this)
        trafficAutoProfileDetector = TrafficAutoProfileDetector()
        relayClient = RelayTunnelClient(
            onDownlinkPacket = { payload ->
                if (!localShaperActive) {
                    writeDownlinkPacketToTun(payload, 0, payload.size)
                    recordRelayDownlinkActivityBatched(payload, 0, payload.size)
                }
            },
            onDownlinkPacketSlice = { buf, off, len ->
                if (!localShaperActive) {
                    writeDownlinkPacketToTun(buf, off, len)
                    recordRelayDownlinkActivityBatched(buf, off, len)
                }
            },
        )
        localShaper = LocalTrafficShaper(
            protectDatagram = { sock -> protect(sock) },
            protectStream = { sock -> protect(sock) },
            onDownlinkPacket = { buf, len ->
                if (localShaperActive) {
                    writeDownlinkPacketToTun(buf, len)
                }
            },
            onDownlinkActivity = { tier, bytes, isUdp ->
                if (localShaperActive) {
                    trafficAutoProfileDetector.recordDownlinkBytes(
                        tier = tier,
                        byteLength = bytes,
                        isUdp = isUdp,
                        nowMs = SystemClock.elapsedRealtime(),
                    )
                }
            },
            bindSelectedDatagramNetwork = { socket, routeId -> bindToSelectedPhysicalNetwork(socket, routeId) },
            bindSelectedStreamNetwork = { socket, routeId -> bindToSelectedPhysicalNetwork(socket, routeId) },
            selectedPhysicalRouteId = { lastPhysicalRouteSelection?.selectedRouteId },
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSession()
                return START_NOT_STICKY
            }
            ACTION_SET_PROFILE_OVERRIDE -> {
                val rawName = intent.getStringExtra(EXTRA_PROFILE_NAME)
                manualProfileOverride = rawName?.let { name ->
                    TrafficProfile.entries.firstOrNull { it.name == name }
                }
                if (localShaperActive &&
                    (manualProfileOverride == null || manualProfileOverride == TrafficProfile.DOWNLOAD)
                ) {
                    localShaper.updatePacer(1.0, null)
                }
                // Policy-only update: NEVER restarts the tunnel!
                SessionStore.update { current ->
                    val effective = manualProfileOverride ?: current.activeProfile
                    current.copy(
                        manualProfileOverride = manualProfileOverride,
                        activeProfile = effective,
                        detectionSource = if (manualProfileOverride != null) "Manual" else current.detectionSource,
                    )
                }
                if (isRunning) {
                    statusNotification.updateIfAllowed(SessionStore.snapshot.value, force = true)
                }
                return START_STICKY
            }
            ACTION_RELOAD_CONFIG -> {
                applyBackendConfigLive(BackendConfigStore.ensureLoaded(this))
                return START_STICKY
            }
            ACTION_START, null -> {
                val rawName = intent?.getStringExtra(EXTRA_PROFILE_NAME)
                if (rawName != null) {
                    manualProfileOverride = TrafficProfile.entries.firstOrNull { it.name == rawName }
                }
                startSessionIdempotent()
                return START_STICKY
            }
            else -> return START_STICKY
        }
    }

    override fun onRevoke() {
        super.onRevoke()
        stopSession()
    }

    override fun onDestroy() {
        stopSessionInternal(callStopSelf = false)
        uidFlowClassifier.shutdown()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun applyBackendConfigLive(newConfig: BackendConfig) {
        val prevPref = activeConfig.enginePreference
        val prevProbeHost = activeConfig.probeHost
        val prevProbePort = activeConfig.probePort
        val prevScope = activeConfig.tunnelScope
        val relayChanged = activeConfig.relayHost != newConfig.relayHost ||
            activeConfig.relayPort != newConfig.relayPort ||
            activeConfig.relayPsk != newConfig.relayPsk ||
            activeConfig.controlPlaneUrl != newConfig.controlPlaneUrl ||
            activeConfig.controlPlaneAppKey != newConfig.controlPlaneAppKey

        activeConfig = newConfig
        networkMonitor.updateProbeEndpoint(newConfig.probeHost, newConfig.probePort)

        // If the user changed tunnel scope (e.g. Hybrid -> Full TUN / Local Shaper) or relay
        // endpoint while VPN is active, hot-restart on Dispatchers.IO so the live tunnel
        // immediately matches Config without blocking the main thread or dropping FGS.
        if (isRunning && (prevScope != newConfig.tunnelScope || relayChanged)) {
            val savedOverride = manualProfileOverride
            serviceScope.launch {
                stopSessionInternal(callStopSelf = false, keepForeground = true)
                manualProfileOverride = savedOverride
                startSessionIdempotent()
            }
            return
        }

        val engineLabel = synchronized(engineLock) {
            if (isRunning && prevPref != newConfig.enginePreference) {
                engineAdapter?.close()
                engineAdapter = NativeEngineBridge.createAdapter(newConfig.enginePreference)
            } else if (isRunning && (prevProbeHost != newConfig.probeHost || prevProbePort != newConfig.probePort)) {
                engineAdapter?.resetBaseline(null)
            }
            engineAdapter?.engineLabel ?: newConfig.enginePreference.label
        }

        SessionStore.update { current ->
            current.copy(
                engineRuntimeLabel = engineLabel,
                backendSummary = newConfig.summaryLabel(),
            )
        }
        if (isRunning) {
            statusNotification.updateIfAllowed(SessionStore.snapshot.value, force = true)
        }
    }

    private fun startSessionIdempotent() {
        val cfg = BackendConfigStore.ensureLoaded(this)
        activeConfig = cfg
        networkMonitor.updateProbeEndpoint(cfg.probeHost, cfg.probePort)

        if (isRunning) {
            statusNotification.updateIfAllowed(SessionStore.snapshot.value, force = true)
            return
        }

        val adapter = synchronized(engineLock) {
            engineAdapter?.close()
            NativeEngineBridge.createAdapter(cfg.enginePreference).also { engineAdapter = it }
        }

        isRunning = true
        fullInternetTunnelActive = false
        localShaperActive = false
        relayStandbyEnabled = false
        controlPlaneActive = false
        relayConnectDiag = null
        hybridArbiter.reset(RouteChoice.NATIVE, SystemClock.elapsedRealtime())
        rxStatBatchCount = 0
        rxStatTcpBytesByTier.fill(0)
        rxStatUdpBytesByTier.fill(0)
        activeTunnelIp = DEFAULT_TUN_IPV4
        localTunTxCount.set(0L)
        synchronized(rttHistoryLock) { rttHistoryWindow.clear() }
        trafficAutoProfileDetector.reset()
        uidFlowClassifier.clearCache()
        appContextDetector.reset()
        currentFecMode = FecMode.OFF
        currentBgPacerRatio = 1.0
        relayReconnectNeeded.set(cfg.hasCustomRelay())

        val startingSnapshot = SessionSnapshot(
            sessionState = SessionState.STARTING,
            qualityState = QualityState.UNKNOWN,
            manualProfileOverride = manualProfileOverride,
            activeProfile = manualProfileOverride ?: TrafficProfile.SAFE_BALANCED,
            networkType = networkMonitor.getNetworkType(),
            engineRuntimeLabel = adapter.engineLabel,
            backendSummary = cfg.summaryLabel(),
            statusDetail = "Starting JITER...",
        )
        SessionStore.update { startingSnapshot }
        promoteToForeground(startingSnapshot)

        sessionJob?.cancel()
        sessionJob = serviceScope.launch {
            bootstrapTunnelAndRunLoop(cfg, adapter.engineLabel)
        }
    }

    private data class StartupNativeProbe(
        val metrics: RouteMetrics?,
        val linkCapacityMbps: Double?,
        val samplesSubmitted: Int,
    )

    private suspend fun probeStartupNativeBaseline(): StartupNativeProbe {
        val ewma = BitwiseEwmaEstimator()
        var lastLoss = 0.0
        var lastCap: Double? = null
        var submitted = 0
        for (i in 0 until STARTUP_PARALLEL_PROBES) {
            if (!isRunning) break
            if (i > 0) delay(STARTUP_PARALLEL_PROBE_GAP_MS)
            val s = networkMonitor.runProbe(socketProtector = { sock -> protect(sock) })
            lastLoss = s.lossPct
            if (s.linkCapacityMbps != null) lastCap = s.linkCapacityMbps
            val rtt = s.rttMs
            if (rtt != null && rtt.isFinite() && rtt > 0.0) {
                ewma.update(rtt, s.timestampMs)
                synchronized(engineLock) {
                    engineAdapter?.submitRtt(rtt, s.timestampMs)
                }
                submitted += 1
            }
        }
        val metrics = if (ewma.isInitialized) {
            RouteMetrics(
                srttMs = ewma.srttMs ?: return StartupNativeProbe(null, lastCap, submitted),
                jitterMs = ewma.jitterMs ?: 0.0,
                lossPct = lastLoss,
                bufferbloatMs = ewma.bufferbloatMs ?: 0.0,
            )
        } else {
            null
        }
        return StartupNativeProbe(metrics = metrics, linkCapacityMbps = lastCap, samplesSubmitted = submitted)
    }

    private suspend fun bootstrapTunnelAndRunLoop(
        storedCfg: BackendConfig,
        runtimeLabel: String,
    ) {
        var cfg = storedCfg
        var tunMode = ActiveTunMode.DIAGNOSTIC
        var tunnelIp = DEFAULT_TUN_IPV4
        var tunnelMtu = 1280
        var startupNote: String? = null
        var startupNativeSamples = 0
        val initialProfile = manualProfileOverride ?: TrafficProfile.SAFE_BALANCED

        val allowRelayAttempt = cfg.tunnelScope == TunnelScope.HYBRID_AUTO ||
            cfg.tunnelScope == TunnelScope.FULL_INTERNET_TUNNEL
        val isSmartHybridStartup = cfg.tunnelScope == TunnelScope.HYBRID_AUTO &&
            cfg.routingMode == RoutingMode.HYBRID_ADAPTIVE

        // Patch 2a + 2b: In Smart Hybrid mode, probe Native ISP in parallel with Control Plane /
        // Relay handshake + 2-hop Relay probe, then commit the faster TUN mode via Formula #1.
        var startupNativeProbe: StartupNativeProbe? = null
        var startupRelayMetrics: RouteMetrics? = null

        coroutineScope {
            val nativeProbeDeferred = if (isSmartHybridStartup && allowRelayAttempt &&
                (cfg.hasControlPlane() || (cfg.hasCustomRelay() && cfg.hasRelayPsk()))
            ) {
                async(Dispatchers.IO) { probeStartupNativeBaseline() }
            } else {
                null
            }

            // 1. Attempt encrypted Relay handshake via Control Plane or Manual Relay + PSK
            if (allowRelayAttempt && cfg.hasControlPlane() && !cfg.hasCustomRelay()) {
                SessionStore.update {
                    it.copy(
                        sessionState = SessionState.CONNECTING,
                        statusDetail = "Selecting best route...",
                    )
                }
                val boot = ControlPlaneClient.bootstrap(
                    baseUrl = cfg.controlPlaneUrl,
                    appKey = cfg.controlPlaneAppKey,
                    preferredRegion = "",
                    networkType = networkMonitor.getNetworkType(),
                    appVersion = BuildConfig.VERSION_NAME,
                )
                if (boot != null && boot.nodes.isNotEmpty()) {
                    for (node in boot.nodes) {
                        val candidateCfg = ControlPlaneClient.applyToConfig(cfg, node, boot.policy)
                        val ok = relayClient.connect(
                            config = candidateCfg,
                            profile = initialProfile,
                            socketProtector = { sock -> protect(sock) },
                        )
                        if (ok) {
                            cfg = candidateCfg
                            activeConfig = candidateCfg
                            networkMonitor.updateProbeEndpoint(cfg.probeHost, cfg.probePort)
                            controlPlaneActive = true
                            relayConnectDiag = null
                            relayReconnectNeeded.set(false)
                            break
                        }
                    }
                    if (!relayClient.isConnected) {
                        val firstNode = boot.nodes.first().id
                        val why = relayClient.lastFailureReason ?: "handshake failed"
                        relayConnectDiag = "CP=OK($firstNode): $why"
                        startupNote = "Relay nodes busy · smart local shaper active"
                    }
                } else {
                    relayConnectDiag = if (boot == null) "CP timeout/unreachable" else "CP empty nodes"
                    startupNote = "Auto server standby · smart local shaper active"
                }
            } else if (allowRelayAttempt && cfg.hasCustomRelay() && cfg.hasRelayPsk()) {
                SessionStore.update {
                    it.copy(
                        sessionState = SessionState.CONNECTING,
                        statusDetail = if (isSmartHybridStartup) {
                            "Probing Native vs Relay..."
                        } else {
                            "Connecting encrypted tunnel..."
                        },
                    )
                }
                val connected = relayClient.connect(
                    config = cfg,
                    profile = initialProfile,
                    socketProtector = { sock -> protect(sock) },
                )
                relayReconnectNeeded.set(false)
                if (connected && relayClient.isEncrypted) {
                    relayConnectDiag = null
                } else if (cfg.tunnelScope == TunnelScope.FULL_INTERNET_TUNNEL &&
                    cfg.failurePolicy == FailurePolicy.FAIL_CLOSED
                ) {
                    relayConnectDiag = relayClient.lastFailureReason ?: "handshake failed"
                    tunMode = ActiveTunMode.FULL_AEAD_RELAY
                    startupNote = "Relay handshake failed · Fail-Closed lockdown active"
                } else {
                    relayConnectDiag = relayClient.lastFailureReason ?: "relay unreachable"
                    startupNote = "Relay unreachable · smart local shaper fallback"
                }
            } else if (cfg.tunnelScope == TunnelScope.FULL_INTERNET_TUNNEL) {
                if (cfg.failurePolicy == FailurePolicy.FAIL_CLOSED) {
                    tunMode = ActiveTunMode.FULL_AEAD_RELAY
                    startupNote = "Full Tunnel requires Relay + PSK · Fail-Closed lockdown"
                } else {
                    startupNote = "Full Tunnel requires Relay + PSK · safe diagnostic fallback"
                }
            }

            // Probe connected Relay twice in Smart Hybrid mode so 2-hop RTT (Leg 1 + Leg 2) settles
            if (isSmartHybridStartup && relayClient.isConnected && relayClient.isEncrypted) {
                for (i in 0 until STARTUP_PARALLEL_PROBES) {
                    if (!isRunning) break
                    if (i > 0) delay(STARTUP_PARALLEL_PROBE_GAP_MS)
                    val rp = relayClient.probeRelay(
                        profile = initialProfile,
                        fecMode = FecMode.OFF,
                        bgPacerRatio = 1.0,
                    )
                    if (rp.reachable && rp.routeMetrics != null) {
                        startupRelayMetrics = rp.routeMetrics
                    }
                }
            }

            startupNativeProbe = nativeProbeDeferred?.await()
        }

        startupNativeSamples = startupNativeProbe?.samplesSubmitted ?: 0

        // Commit decision before `establishTun()` (Patch 2b)
        val nowBootMs = SystemClock.elapsedRealtime()
        if (relayClient.isConnected && relayClient.isEncrypted) {
            if (isSmartHybridStartup) {
                val decision = hybridArbiter.decideStartupRoute(
                    tunnelScope = cfg.tunnelScope,
                    routingMode = cfg.routingMode,
                    profile = initialProfile,
                    nativeMetrics = startupNativeProbe?.metrics,
                    relayMetrics = startupRelayMetrics,
                    relayAvailable = true,
                    nativeBandwidthMbps = startupNativeProbe?.linkCapacityMbps,
                    nowMs = nowBootMs,
                )
                relayStandbyEnabled = cfg.hasCustomRelay() && cfg.hasRelayPsk()
                if (decision.chosenRoute == RouteChoice.RELAY) {
                    tunMode = ActiveTunMode.FULL_AEAD_RELAY
                    tunnelIp = relayClient.assignedIpv4 ?: DEFAULT_TUN_IPV4
                    tunnelMtu = relayClient.acceptedMtu
                    startupNote = decision.reason
                } else {
                    // Keep relayClient connected in warm standby for Patch 3 live failover!
                    tunMode = ActiveTunMode.DIAGNOSTIC
                    tunnelIp = DEFAULT_TUN_IPV4
                    startupNote = decision.reason
                }
            } else if (cfg.tunnelScope == TunnelScope.FULL_INTERNET_TUNNEL ||
                cfg.tunnelScope == TunnelScope.HYBRID_AUTO
            ) {
                tunMode = ActiveTunMode.FULL_AEAD_RELAY
                tunnelIp = relayClient.assignedIpv4 ?: DEFAULT_TUN_IPV4
                tunnelMtu = relayClient.acceptedMtu
                hybridArbiter.reset(initialRoute = RouteChoice.RELAY, nowMs = nowBootMs)
            }
        } else {
            relayStandbyEnabled = isSmartHybridStartup && cfg.hasCustomRelay() && cfg.hasRelayPsk()
            hybridArbiter.reset(
                initialRoute = if (tunMode == ActiveTunMode.FULL_AEAD_RELAY) {
                    RouteChoice.RELAY
                } else {
                    RouteChoice.NATIVE
                },
                nowMs = nowBootMs,
            )
        }

        // 2. Mode B (Stage 6 Hybrid Fallback / Smart Local Shaper):
        //    Whenever no VPS AEAD tunnel is committed and scope allows Hybrid/Local, start the
        //    native smoltcp + non-blocking UDP Local Traffic Shaper (0.0.0.0/0, full 1500 MTU)
        val wantsLocalShaper = tunMode != ActiveTunMode.FULL_AEAD_RELAY &&
            (cfg.tunnelScope == TunnelScope.HYBRID_AUTO ||
                cfg.tunnelScope == TunnelScope.LOCAL_SHAPER_ONLY)

        if (wantsLocalShaper) {
            val localMtu = LOCAL_SHAPER_MTU
            if (LocalTcpNativeBridge.isSupported() && localShaper.start(mtu = localMtu)) {
                tunMode = ActiveTunMode.LOCAL_SHAPER
                tunnelMtu = localMtu
                localShaperActive = true
                if (!relayStandbyEnabled) {
                    relayReconnectNeeded.set(false)
                }
            } else {
                tunMode = ActiveTunMode.DIAGNOSTIC
                localShaperActive = false
                startupNote = startupNote ?: "Native local stack unavailable · diagnostic fallback"
            }
        }

        if (!isRunning) {
            localShaper.stop()
            return
        }

        val pfd = establishTun(
            localIpv4 = tunnelIp,
            mtu = tunnelMtu,
            mode = tunMode,
        )
        if (pfd == null) {
            localShaper.stop()
            SessionStore.update {
                it.copy(
                    sessionState = SessionState.ERROR,
                    statusDetail = "VPN permission revoked or TUN interface unavailable",
                )
            }
            stopSessionInternal(callStopSelf = true)
            return
        }

        tunInterface = pfd
        fullInternetTunnelActive = (tunMode == ActiveTunMode.FULL_AEAD_RELAY)
        localShaperActive = (tunMode == ActiveTunMode.LOCAL_SHAPER)
        activeTunnelIp = tunnelIp
        synchronized(tunWriteLock) {
            tunOutStream = FileOutputStream(pfd.fileDescriptor)
        }

        val activeInit = SessionStore.snapshot.value.copy(
            sessionState = SessionState.ACTIVE,
            selectedRoute = if (fullInternetTunnelActive) RouteChoice.RELAY else RouteChoice.NATIVE,
            controlPlaneActive = controlPlaneActive,
            localShaperActive = localShaperActive,
            relayConnected = relayClient.isConnected,
            relayEncrypted = relayClient.isEncrypted,
            relayNativeAead = relayClient.isNativeAeadActive,
            relayConnectDiag = relayConnectDiag,
            fullInternetTunnelActive = fullInternetTunnelActive,
            assignedTunnelIp = tunnelIp,
            relayRegion = relayClient.stats().region,
            backendSummary = cfg.summaryLabel(),
            statusDetail = startupNote ?: when (tunMode) {
                ActiveTunMode.FULL_AEAD_RELAY ->
                    "Full Tunnel AEAD active ($tunnelIp) · $runtimeLabel"
                ActiveTunMode.LOCAL_SHAPER ->
                    "Local Traffic Shaper active (No-VPS) · $runtimeLabel"
                ActiveTunMode.DIAGNOSTIC ->
                    "Diagnostic TUN active · $runtimeLabel"
            },
        )
        SessionStore.update { activeInit }
        statusNotification.updateIfAllowed(activeInit, force = true)

        networkMonitor.startObservingNetwork { newType ->
            synchronized(engineLock) {
                engineAdapter?.resetBaseline(null)
            }
            baselineResetRequested.set(true)
            if ((!localShaperActive || relayStandbyEnabled) && activeConfig.hasCustomRelay()) {
                relayReconnectNeeded.set(true)
            }
            SessionStore.update { current ->
                current.copy(
                    networkType = newType,
                    statusDetail = "Network switched to $newType — recalibrating baseline",
                )
            }
        }

        startPhysicalNetworkDiscoveryAndProbes()

        startTunDataPlaneThread(pfd)

        runClosedLoopMonitor(
            initialFallbackWarning = startupNote,
            preWarmedStartup = startupNativeSamples >= STARTUP_PARALLEL_PROBES,
        )
    }

    /**
     * Discovers and measures physical networks while GO is active, then feeds only the
     * latest live inventory and fresh per-network measurements into the Rust selector.
     * LocalTrafficShaper applies the selected Network to newly-created TCP/UDP sockets.
     */
    private fun startPhysicalNetworkDiscoveryAndProbes() {
        physicalRouteSelector?.close()
        physicalRouteSelector = PhysicalRouteSelectorBridge().takeIf { it.isAvailable }
        lastPhysicalRouteSelection = null
        try {
            networkDiscovery.start { snapshot ->
                val liveHandles = snapshot.mapTo(HashSet()) { it.networkHandle }
                physicalProbeSnapshots.keys.removeIf { it !in liveHandles }
            }
        } catch (_: SecurityException) {
            return
        } catch (_: RuntimeException) {
            return
        }

        physicalProbeJob?.cancel()
        val generation = physicalProbeGeneration.incrementAndGet()
        physicalProbeJob = serviceScope.launch(Dispatchers.IO) {
            while (isActive && isRunning && generation == physicalProbeGeneration.get()) {
                val candidates = networkDiscovery.snapshot()
                    .filter { it.isPotentialRoute }

                for (candidate in candidates) {
                    if (!isActive || !isRunning) break
                    val network = networkDiscovery.getNetwork(candidate.networkHandle) ?: continue
                    val config = activeConfig
                    val sample = physicalNetworkProbe.probe(
                        network = network,
                        routeId = candidate.networkHandle,
                        host = config.probeHost,
                        port = config.probePort,
                        timeoutMs = PhysicalNetworkProbe.DEFAULT_TIMEOUT_MS,
                        protectSocket = { socket -> protect(socket) },
                    )
                    // A blocking connect may finish after cancellation. Never let an old
                    // GO session publish into a stopped or newly restarted session.
                    if (!isActive || !isRunning || generation != physicalProbeGeneration.get()) break
                    physicalProbeSnapshots[candidate.networkHandle] = sample
                }

                if (isActive && isRunning && generation == physicalProbeGeneration.get()) {
                    // A network can disappear while its blocking TCP probe is in flight.
                    // Never select from the earlier loop snapshot: refresh the inventory after
                    // probing and require a still-registered Android Network for every route.
                    val liveCandidates = networkDiscovery.snapshot().filter { candidate ->
                        candidate.isPotentialRoute &&
                            networkDiscovery.getNetwork(candidate.networkHandle) != null
                    }
                    val liveHandles = liveCandidates.mapTo(HashSet()) { it.networkHandle }
                    physicalProbeSnapshots.keys.removeIf { it !in liveHandles }
                    val liveSnapshots = physicalProbeSnapshots.filterKeys { it in liveHandles }

                    val profile = manualProfileOverride ?: SessionStore.snapshot.value.activeProfile
                    lastPhysicalRouteSelection = physicalRouteSelector?.select(
                        candidates = liveCandidates,
                        snapshots = liveSnapshots,
                        profile = profile,
                        nowMs = SystemClock.elapsedRealtime(),
                    )
                }
                delay(PHYSICAL_ROUTE_PROBE_INTERVAL_MS)
            }
        }
    }

    /**
     * Bind only newly-created Local Traffic Shaper sockets. If selection is absent, stale,
     * or the platform rejects the bind, keep Android's normal default-network behavior.
     */
    private fun bindToSelectedPhysicalNetwork(socket: java.net.Socket, routeId: Long?): Boolean {
        routeId ?: return true
        val candidate = networkDiscovery.snapshot().firstOrNull {
            it.networkHandle == routeId && it.isEligibleForRouting
        } ?: return true
        val network = networkDiscovery.getNetwork(candidate.networkHandle) ?: return true
        return try {
            network.bindSocket(socket)
            true
        } catch (_: Exception) {
            // The caller discards this socket and creates a fresh protected default-route socket.
            false
        }
    }

    private fun bindToSelectedPhysicalNetwork(socket: java.net.DatagramSocket, routeId: Long?): Boolean {
        routeId ?: return true
        val candidate = networkDiscovery.snapshot().firstOrNull {
            it.networkHandle == routeId && it.isEligibleForRouting
        } ?: return true
        val network = networkDiscovery.getNetwork(candidate.networkHandle) ?: return true
        return try {
            network.bindSocket(socket)
            true
        } catch (_: Exception) {
            // The caller discards this socket and creates a fresh protected default-route socket.
            false
        }
    }

    private fun stopPhysicalNetworkDiscoveryAndProbes() {
        physicalProbeGeneration.incrementAndGet()
        physicalRouteSelector?.close()
        physicalRouteSelector = null
        lastPhysicalRouteSelection = null
        physicalProbeJob?.cancel()
        physicalProbeJob = null
        try {
            networkDiscovery.stop()
        } catch (_: RuntimeException) {
            // Network observation must never block VPN teardown.
        }
        physicalNetworkProbe.clear()
        physicalProbeSnapshots.clear()
    }

    /**
     * Patch 3: Live TUN Hot-Switch (`LOCAL_SHAPER <-> FULL_AEAD_RELAY`) on `Dispatchers.IO`
     * without tearing down Foreground Service or dropping standby Relay sessions.
     */
    private fun hotSwitchTunMode(
        targetMode: ActiveTunMode,
        cfg: BackendConfig,
        profile: TrafficProfile,
        pacerLinkMbps: Double?,
    ): Boolean {
        if (!isRunning) return false
        val currentlyRelay = fullInternetTunnelActive && !localShaperActive
        val currentlyLocal = localShaperActive && !fullInternetTunnelActive
        if (targetMode == ActiveTunMode.FULL_AEAD_RELAY && currentlyRelay) return true
        if (targetMode == ActiveTunMode.LOCAL_SHAPER && currentlyLocal) return true

        return when (targetMode) {
            ActiveTunMode.FULL_AEAD_RELAY -> {
                if (!relayClient.isConnected || !relayClient.isEncrypted) {
                    val ok = relayClient.connect(
                        config = cfg,
                        profile = profile,
                        socketProtector = { sock -> protect(sock) },
                    )
                    if (!ok || !relayClient.isEncrypted) return false
                }
                val newIp = relayClient.assignedIpv4 ?: DEFAULT_TUN_IPV4
                val newMtu = relayClient.acceptedMtu
                val newPfd = establishTun(
                    localIpv4 = newIp,
                    mtu = newMtu,
                    mode = ActiveTunMode.FULL_AEAD_RELAY,
                ) ?: return false

                val oldPfd = tunInterface
                val oldOut: FileOutputStream?
                synchronized(tunWriteLock) {
                    oldOut = tunOutStream
                    tunOutStream = FileOutputStream(newPfd.fileDescriptor)
                }

                // Flip mode flags BEFORE closing old TUN so downlink callbacks route cleanly
                localShaperActive = false
                fullInternetTunnelActive = true
                activeTunnelIp = newIp
                tunInterface = newPfd

                try {
                    oldOut?.close()
                } catch (_: Exception) {
                }
                try {
                    oldPfd?.close()
                } catch (_: Exception) {
                }
                stopTunDataPlaneThread()
                localShaper.stop()

                startTunDataPlaneThread(newPfd)
                relayClient.syncPolicy(
                    profile = profile,
                    fecMode = currentFecMode,
                    bgPacerRatio = currentBgPacerRatio,
                    estimatedLinkMbps = pacerLinkMbps,
                )
                true
            }
            ActiveTunMode.LOCAL_SHAPER -> {
                if (!LocalTcpNativeBridge.isSupported() || !localShaper.start(mtu = LOCAL_SHAPER_MTU)) {
                    return false
                }
                val newPfd = establishTun(
                    localIpv4 = DEFAULT_TUN_IPV4,
                    mtu = LOCAL_SHAPER_MTU,
                    mode = ActiveTunMode.LOCAL_SHAPER,
                )
                if (newPfd == null) {
                    localShaper.stop()
                    return false
                }

                val oldPfd = tunInterface
                val oldOut: FileOutputStream?
                synchronized(tunWriteLock) {
                    oldOut = tunOutStream
                    tunOutStream = FileOutputStream(newPfd.fileDescriptor)
                }

                // Flip mode flags while keeping relayClient connected in warm standby!
                localShaperActive = true
                fullInternetTunnelActive = false
                activeTunnelIp = DEFAULT_TUN_IPV4
                tunInterface = newPfd

                try {
                    oldOut?.close()
                } catch (_: Exception) {
                }
                try {
                    oldPfd?.close()
                } catch (_: Exception) {
                }
                stopTunDataPlaneThread()

                synchronized(engineLock) {
                    engineAdapter?.configureSchedulerPacer(1.0, pacerLinkMbps ?: 25.0)
                }
                localShaper.updatePacer(currentBgPacerRatio, pacerLinkMbps)
                startTunDataPlaneThread(newPfd)
                true
            }
            ActiveTunMode.DIAGNOSTIC -> false
        }
    }

    private fun startTunDataPlaneThread(pfd: ParcelFileDescriptor) {
        stopTunDataPlaneThread()
        if (!localShaperActive) {
            synchronized(relayTxWakeLock) {
                relayTxPending = false
            }
            val txThread = Thread({
                try {
                    Process.setThreadPriority(Process.THREAD_PRIORITY_DISPLAY)
                } catch (_: Throwable) {
                    // Best-effort OS priority boost
                }
                runRelayTxLoop()
            }, "jiter-relay-tx").apply {
                isDaemon = true
                priority = (Thread.MAX_PRIORITY - 1).coerceIn(Thread.NORM_PRIORITY, Thread.MAX_PRIORITY)
                start()
            }
            relayTxThread = txThread
        }
        val thread = Thread({
            try {
                Process.setThreadPriority(Process.THREAD_PRIORITY_DISPLAY)
            } catch (_: Throwable) {
                // Best-effort OS priority boost
            }
            runTunDataPlanePump(pfd)
        }, "jiter-tun-pump").apply {
            isDaemon = true
            priority = (Thread.MAX_PRIORITY - 1).coerceIn(Thread.NORM_PRIORITY, Thread.MAX_PRIORITY)
            start()
        }
        tunPumpThread = thread
    }

    private fun stopTunDataPlaneThread() {
        val txThread = relayTxThread
        relayTxThread = null
        if (txThread != null) {
            synchronized(relayTxWakeLock) {
                relayTxPending = false
                relayTxWakeLock.notifyAll()
            }
            txThread.interrupt()
            try {
                txThread.join(500L)
            } catch (_: InterruptedException) {
                // Ignore interrupt during teardown
            }
        }

        val thread = tunPumpThread ?: return
        tunPumpThread = null
        thread.interrupt()
        try {
            thread.join(800L)
        } catch (_: InterruptedException) {
            // Ignore interrupt during teardown
        }
    }

    private fun establishTun(
        localIpv4: String,
        mtu: Int,
        mode: ActiveTunMode,
    ): ParcelFileDescriptor? {
        return try {
            val builder = Builder()
                .setSession(
                    when (mode) {
                        ActiveTunMode.FULL_AEAD_RELAY -> "JITER Full AEAD Tunnel"
                        ActiveTunMode.LOCAL_SHAPER -> "JITER Local Traffic Shaper"
                        ActiveTunMode.DIAGNOSTIC -> "JITER Diagnostic Monitor"
                    },
                )
                .setMtu(mtu.coerceIn(576, 1500))
                .setBlocking(true)
                .addAddress(localIpv4, 32)

            // Exclude JITER's own process so outbound sockets & probes never loop into TUN
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
                // VpnService.protect() still shields every socket
            }

            when (mode) {
                ActiveTunMode.FULL_AEAD_RELAY -> {
                    // IPv4-only full tunnel (matches IPv4 relay + jiter0 gateway).
                    // Deliberately omits `::/0` so dual-stack apps never hit a 150-250 ms
                    // Happy Eyeballs IPv6 blackhole timeout before falling back to IPv4.
                    builder
                        .addRoute("0.0.0.0", 0)
                        .addDnsServer("1.1.1.1")
                        .addDnsServer("8.8.8.8")
                }
                ActiveTunMode.LOCAL_SHAPER -> {
                    // Captures all IPv4 app traffic for local 3-tier priority shaping & TCP BG pacing
                    // while leaving carrier IPv6/VoLTE/IMS untouched.
                    builder
                        .addRoute("0.0.0.0", 0)
                        .addDnsServer("1.1.1.1")
                        .addDnsServer("8.8.8.8")
                }
                ActiveTunMode.DIAGNOSTIC -> {
                    builder.addRoute("10.77.0.0", 24)
                }
            }

            builder.establish()
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Stage 6 Real TUN Data-Plane Loop:
     *   TUN fd -> Android OS Category UID classifier -> C IPv4 parser
     *          -> C++ slab PacketPool + 3-tier TrafficScheduler
     *          -> Live TrafficAutoProfileDetector (zero Usage Access needed!)
     *          -> Mode A: Protected UDP Relay (AEAD + XOR FEC)
     *          -> Mode B: Local Traffic Shaper (Rust smoltcp TCP + Non-blocking UDP + TCP BG Pacer)
     */
    private fun runTunDataPlanePump(pfd: ParcelFileDescriptor) {
        val inStream = FileInputStream(pfd.fileDescriptor)
        val rxBuf = ByteArray(2048)
        val txBuf = ByteArray(2048)
        val outTierAndLen = IntArray(2)

        try {
            while (isRunning && !Thread.currentThread().isInterrupted) {
                val readLen = inStream.read(rxBuf)
                if (readLen <= 0) {
                    if (!isRunning) break
                    continue
                }
                // Fast drop for non-IPv4 packets (e.g. stray IPv6 neighbor discovery)
                if (readLen < 20 || ((rxBuf[0].toInt() ushr 4) and 0x0F) != 4) {
                    continue
                }
                val nowMs = SystemClock.elapsedRealtime()
                val flowClass = uidFlowClassifier.classifyFlow(rxBuf, readLen, nowMs)

                // Record activity directly from the current incoming packet (never on unrelated
                // dequeued packets) while flagging DNS / ICMP / TCP ACK control frames so they
                // keep VIP queue priority without false-triggering GAME mode!
                recordPacketActivity(rxBuf, readLen, flowClass, nowMs)

                if (localShaperActive) {
                    synchronized(engineLock) {
                        engineAdapter?.enqueueTunPacket(rxBuf, readLen, nowMs, tierOverride = flowClass.qosTier)
                    }
                    while (isRunning) {
                        var hasPacket = false
                        var tier = 0
                        var pktLen = 0
                        synchronized(engineLock) {
                            val adapter = engineAdapter
                            if (adapter != null && adapter.dequeueScheduledPacket(nowMs, txBuf, outTierAndLen)) {
                                tier = outTierAndLen[0]
                                pktLen = outTierAndLen[1]
                                hasPacket = pktLen > 0
                            }
                        }
                        if (!hasPacket) break
                        localTunTxCount.incrementAndGet()
                        localShaper.submitScheduledPacket(txBuf, pktLen, tier)
                    }
                } else {
                    // Mode A decoupled pipeline: enqueue under engineLock (< 2 us) and wake
                    // dedicated `jiter-relay-tx` thread so AEAD crypto + UDP send never block
                    // TUN reads and paced background packets never stall behind inStream.read().
                    synchronized(engineLock) {
                        engineAdapter?.enqueueTunPacket(rxBuf, readLen, nowMs, tierOverride = flowClass.qosTier)
                    }
                    synchronized(relayTxWakeLock) {
                        relayTxPending = true
                        relayTxWakeLock.notify()
                    }
                }
            }
        } catch (_: Exception) {
            // Normal exit when tunInterface is closed on STOP
        }
    }

    /**
     * Dedicated Mode A Relay TX thread (`jiter-relay-tx`):
     * Drains C++ 3-tier `TrafficScheduler`, performs ChaCha20-Poly1305 AEAD encryption and
     * protected UDP transmission OUTSIDE `engineLock`, and wakes every 1 ms whenever background
     * pacing is active so deferred `q_bg_` packets drain smoothly without stalling.
     */
    private fun runRelayTxLoop() {
        val txBuf = ByteArray(2048)
        val outTierAndLen = IntArray(2)
        try {
            while (isRunning && !localShaperActive && !Thread.currentThread().isInterrupted) {
                while (isRunning && !localShaperActive) {
                    val nowMs = SystemClock.elapsedRealtime()
                    var hasPacket = false
                    var tier = 0
                    var pktLen = 0
                    synchronized(engineLock) {
                        val adapter = engineAdapter
                        if (adapter != null && adapter.dequeueScheduledPacket(nowMs, txBuf, outTierAndLen)) {
                            tier = outTierAndLen[0]
                            pktLen = outTierAndLen[1]
                            hasPacket = pktLen > 0
                        }
                    }
                    if (!hasPacket) break
                    localTunTxCount.incrementAndGet()
                    if (relayClient.isConnected) {
                        relayClient.sendDataPacket(
                            trafficTier = tier,
                            rawIpv4 = txBuf,
                            length = pktLen,
                            fecMode = currentFecMode,
                            bgPacerRatio = currentBgPacerRatio,
                        )
                    }
                }
                if (!isRunning || localShaperActive) break
                synchronized(relayTxWakeLock) {
                    if (relayTxPending) {
                        relayTxPending = false
                    } else {
                        val waitMs = if (currentBgPacerRatio < 0.99) 1L else 20L
                        relayTxWakeLock.wait(waitMs)
                        relayTxPending = false
                    }
                }
            }
        } catch (_: InterruptedException) {
            // Normal exit on STOP
        } catch (_: Exception) {
            // Normal exit on teardown
        }
    }

    private fun recordRelayDownlinkActivityBatched(payload: ByteArray, offset: Int, length: Int) {
        if (length < 20 || offset < 0 || offset + length > payload.size) return
        val b0 = payload[offset].toInt()
        val version = (b0 ushr 4) and 0x0F
        val ihl = (b0 and 0x0F) * 4
        if (version != 4 || ihl < 20 || ihl > length) return
        val proto = payload[offset + 9].toInt() and 0xFF
        val srcPort = if ((proto == 6 || proto == 17) && ihl + 2 <= length) {
            ((payload[offset + ihl].toInt() and 0xFF) shl 8) or
                (payload[offset + ihl + 1].toInt() and 0xFF)
        } else {
            0
        }
        val isUdp = proto == 17
        val tier = when {
            proto == 1 -> RelayProtocol.TIER_GAME
            isUdp && (srcPort == 53 || length <= 320) -> RelayProtocol.TIER_GAME
            isUdp -> RelayProtocol.TIER_STREAMING
            proto == 6 && length <= 96 -> RelayProtocol.TIER_GAME
            proto == 6 && (srcPort == 443 || srcPort == 80) -> RelayProtocol.TIER_STREAMING
            else -> RelayProtocol.TIER_BACKGROUND
        }
        if (isUdp) {
            rxStatUdpBytesByTier[tier] += length
        } else {
            rxStatTcpBytesByTier[tier] += length
        }
        rxStatBatchCount += 1
        if (rxStatBatchCount >= DOWNLINK_STAT_BATCH_PACKETS) {
            rxStatBatchCount = 0
            val nowMs = SystemClock.elapsedRealtime()
            for (t in 0..2) {
                val tcpBytes = rxStatTcpBytesByTier[t]
                if (tcpBytes > 0) {
                    rxStatTcpBytesByTier[t] = 0
                    trafficAutoProfileDetector.recordDownlinkBytes(
                        tier = t,
                        byteLength = tcpBytes,
                        isUdp = false,
                        nowMs = nowMs,
                    )
                }
                val udpBytes = rxStatUdpBytesByTier[t]
                if (udpBytes > 0) {
                    rxStatUdpBytesByTier[t] = 0
                    trafficAutoProfileDetector.recordDownlinkBytes(
                        tier = t,
                        byteLength = udpBytes,
                        isUdp = true,
                        nowMs = nowMs,
                    )
                }
            }
        }
    }

    private fun recordPacketActivity(
        rawIpv4: ByteArray,
        length: Int,
        flowClass: com.jiter.app.context.FlowClassification,
        nowMs: Long,
    ) {
        if (length < 20) return
        val version = (rawIpv4[0].toInt() ushr 4) and 0x0F
        val ihl = (rawIpv4[0].toInt() and 0x0F) * 4
        if (version != 4 || ihl < 20 || ihl > length) return

        val proto = rawIpv4[9].toInt() and 0xFF
        val dstPort = if ((proto == 6 || proto == 17) && ihl + 4 <= length) {
            ((rawIpv4[ihl + 2].toInt() and 0xFF) shl 8) or (rawIpv4[ihl + 3].toInt() and 0xFF)
        } else {
            0
        }
        val isControl = proto == 1 ||
            dstPort == 53 ||
            dstPort == 853 ||
            (proto == 6 && length <= 96)

        val inferredTier = when {
            flowClass.qosTier in 0..2 -> flowClass.qosTier
            proto == 1 -> RelayProtocol.TIER_GAME
            proto == 17 && (dstPort == 53 || length <= 320) -> RelayProtocol.TIER_GAME
            proto == 17 -> RelayProtocol.TIER_STREAMING
            proto == 6 && length <= 96 -> RelayProtocol.TIER_GAME
            proto == 6 && (dstPort == 443 || dstPort == 80) -> RelayProtocol.TIER_STREAMING
            else -> RelayProtocol.TIER_BACKGROUND
        }

        trafficAutoProfileDetector.recordPacket(
            tier = inferredTier,
            byteLength = length,
            uidMatched = flowClass.uidMatched,
            nowMs = nowMs,
            protocol = proto,
            dstPort = dstPort,
            uidProfile = flowClass.appProfile,
            isControlPacket = isControl,
        )
    }

    private fun writeDownlinkPacketToTun(payload: ByteArray, length: Int) {
        writeDownlinkPacketToTun(payload, 0, length)
    }

    private fun writeDownlinkPacketToTun(payload: ByteArray, offset: Int, length: Int) {
        if (!isRunning || length <= 0 || offset < 0 || offset + length > payload.size) return
        synchronized(tunWriteLock) {
            try {
                tunOutStream?.write(payload, offset, length)
            } catch (_: Exception) {
                // Ignore write failure during teardown
            }
        }
    }

    private suspend fun runClosedLoopMonitor(
        initialFallbackWarning: String?,
        preWarmedStartup: Boolean = false,
    ) {
        var persistentWarning = initialFallbackWarning
        var didStartupWarmup = preWarmedStartup
        val baselineWindow = ArrayDeque<Pair<Long, Double>>(64)
        var steadyLowJitterStreak = 0
        var lastStandbyReconnectMs = 0L

        while (serviceScope.isActive && isRunning) {
            if (baselineResetRequested.getAndSet(false)) {
                baselineWindow.clear()
                steadyLowJitterStreak = 0
            }

            val cfg = activeConfig
            val nowElapsedMs = SystemClock.elapsedRealtime()
            val packetAssessment = trafficAutoProfileDetector.evaluate(nowElapsedMs)
            val usageDetected = appContextDetector.detect()

            val (effectiveProfile, detectionSource) = resolveEffectiveProfile(
                manualOverride = manualProfileOverride,
                usageDetected = usageDetected,
                packetAssessment = packetAssessment,
            )

            // Patch 3: Maintain Relay session both when Mode A is active AND in warm standby during
            // Mode B Smart Hybrid so we can continuously monitor Relay 2-hop RTT for live failover.
            val monitorRelay = cfg.hasCustomRelay() && (!localShaperActive || relayStandbyEnabled)
            if (monitorRelay) {
                val explicitReconnect = relayReconnectNeeded.getAndSet(false)
                val needsReconnect = explicitReconnect ||
                    !relayClient.matchesConfig(cfg) ||
                    !relayClient.isConnected
                val backoffOk = !localShaperActive ||
                    explicitReconnect ||
                    (nowElapsedMs - lastStandbyReconnectMs) >= STANDBY_RECONNECT_BACKOFF_MS
                if (needsReconnect && backoffOk) {
                    lastStandbyReconnectMs = nowElapsedMs
                    val ok = relayClient.connect(
                        config = cfg,
                        profile = effectiveProfile,
                        socketProtector = { sock -> protect(sock) },
                    )
                    if (ok) {
                        relayConnectDiag = null
                        if (!localShaperActive) {
                            persistentWarning = null
                        }
                    } else if (localShaperActive) {
                        relayConnectDiag = relayClient.lastFailureReason
                    }
                }
            } else if (!localShaperActive && (relayClient.isConnected || relayReconnectNeeded.getAndSet(false))) {
                relayClient.disconnect(sendGoodbye = true)
            }

            var sample = networkMonitor.runProbe(socketProtector = { sock -> protect(sock) })
            val firstRtt = sample.rttMs
            if (!didStartupWarmup && firstRtt != null && isRunning) {
                didStartupWarmup = true
                // Warm up 2 extra fast probes (150 ms apart) on session start so RFC 6298 initial
                // RTTVAR (R/2) settles to true network jitter instead of flashing YELLOW on healthy 4G.
                synchronized(engineLock) {
                    engineAdapter?.submitRtt(firstRtt, sample.timestampMs)
                }
                recordBaselineSample(baselineWindow, sample.timestampMs, firstRtt)
                repeat(STARTUP_WARMUP_EXTRA_PROBES) {
                    if (!isRunning) return@repeat
                    delay(STARTUP_WARMUP_INTERVAL_MS)
                    val warm = networkMonitor.runProbe(socketProtector = { sock -> protect(sock) })
                    val warmRtt = warm.rttMs
                    if (warmRtt != null) {
                        synchronized(engineLock) {
                            engineAdapter?.submitRtt(warmRtt, warm.timestampMs)
                        }
                        recordBaselineSample(baselineWindow, warm.timestampMs, warmRtt)
                        sample = warm
                    }
                }
            } else if (firstRtt != null) {
                didStartupWarmup = true
                synchronized(engineLock) {
                    engineAdapter?.submitRtt(firstRtt, sample.timestampMs)
                }
                recordBaselineSample(baselineWindow, sample.timestampMs, firstRtt)
            }

            val observedThroughputMbps = maxOf(
                sample.estimatedThroughputMbps ?: 0.0,
                packetAssessment.observedGoodputMbps ?: 0.0,
            ).takeIf { it > 0.0 }
            val scorerBandwidthMbps = resolveScorerBandwidthMbps(
                linkCapacityMbps = sample.linkCapacityMbps,
                observedThroughputMbps = observedThroughputMbps,
            )
            val pacerLinkMbps = scorerBandwidthMbps ?: observedThroughputMbps
            val displayThroughputMbps = observedThroughputMbps ?: sample.linkCapacityMbps

            val relayProbe = if (monitorRelay && relayClient.isConnected) {
                relayClient.probeRelay(
                    profile = effectiveProfile,
                    fecMode = if (localShaperActive) FecMode.OFF else currentFecMode,
                    bgPacerRatio = if (localShaperActive) 1.0 else currentBgPacerRatio,
                )
            } else {
                null
            }

            val stepOut = synchronized(engineLock) {
                val adapter = engineAdapter ?: return@synchronized null
                val res = adapter.step(
                    nowMs = sample.timestampMs,
                    profile = effectiveProfile,
                    lossPct = sample.lossPct,
                    bandwidthMbps = scorerBandwidthMbps,
                    alternateRoute = relayProbe?.routeMetrics,
                )
                val srtt = res.srttMs
                val jit = res.jitterMs
                val bloat = res.bufferbloatMs
                if (srtt != null && jit != null && bloat != null &&
                    jit < STEADY_BASELINE_MAX_JITTER_MS && sample.lossPct == 0.0
                ) {
                    steadyLowJitterStreak += 1
                } else {
                    steadyLowJitterStreak = 0
                }
                if (srtt != null && jit != null && bloat != null && baselineWindow.size >= 2) {
                    val spanMs = baselineWindow.last().first - baselineWindow.first().first
                    val windowMinRtt = baselineWindow.minOf { it.second }
                    if (shouldRecalibrateSteadyBaseline(
                            bloatMs = bloat,
                            srttMs = srtt,
                            jitterMs = jit,
                            lossPct = sample.lossPct,
                            steadyStreak = steadyLowJitterStreak,
                            windowSpanMs = spanMs,
                            windowMinRttMs = windowMinRtt,
                        )
                    ) {
                        adapter.resetBaseline(windowMinRtt)
                        steadyLowJitterStreak = 0
                    }
                }
                if (localShaperActive) {
                    // In Mode B Local Shaper, LocalTrafficShaper handles smooth 50 ms TCP rwnd
                    // downlink pacing. Keep the C++ scheduler's outbound queue unthrottled so
                    // outbound TCP ACKs never stall behind a blocking TUN read().
                    adapter.configureSchedulerPacer(1.0, pacerLinkMbps ?: 25.0)
                }
                Pair(adapter.engineLabel, res)
            } ?: break

            val (runtimeLabel, engineOut) = stepOut
            val baseDecision = engineOut.decision

            // Patches 1 + 3 + 4 + 5: Evaluate Smart Hybrid hot-switch before actuation & snapshot
            if (cfg.tunnelScope == TunnelScope.HYBRID_AUTO &&
                cfg.routingMode == RoutingMode.HYBRID_ADAPTIVE &&
                (localShaperActive || fullInternetTunnelActive)
            ) {
                val nativeMetrics = if (sample.networkType == "Offline") {
                    null
                } else {
                    val srtt = engineOut.srttMs ?: sample.rttMs
                    if (srtt != null) {
                        RouteMetrics(
                            srttMs = srtt,
                            jitterMs = engineOut.jitterMs ?: 0.0,
                            lossPct = sample.lossPct,
                            bufferbloatMs = engineOut.bufferbloatMs ?: 0.0,
                        )
                    } else {
                        null
                    }
                }
                val switchDecision = hybridArbiter.evaluateHotSwitch(
                    nowMs = sample.timestampMs,
                    tunnelScope = cfg.tunnelScope,
                    routingMode = cfg.routingMode,
                    failurePolicy = cfg.failurePolicy,
                    profile = effectiveProfile,
                    nativeMetrics = nativeMetrics,
                    nativeRecentFailures = sample.recentFailures,
                    relayMetrics = relayProbe?.routeMetrics,
                    relayReachable = relayProbe?.reachable == true && relayClient.isConnected && relayClient.isEncrypted,
                    relayRecentFailures = relayProbe?.recentFailures ?: 0,
                    nativeBandwidthMbps = scorerBandwidthMbps,
                )
                if (switchDecision.shouldHotSwitch) {
                    val targetTunMode = if (switchDecision.targetRoute == RouteChoice.RELAY) {
                        ActiveTunMode.FULL_AEAD_RELAY
                    } else {
                        ActiveTunMode.LOCAL_SHAPER
                    }
                    val switched = hotSwitchTunMode(
                        targetMode = targetTunMode,
                        cfg = cfg,
                        profile = effectiveProfile,
                        pacerLinkMbps = pacerLinkMbps,
                    )
                    if (switched) {
                        hybridArbiter.confirmSwitchApplied(switchDecision.targetRoute, sample.timestampMs)
                        persistentWarning = switchDecision.reason
                    }
                }
            }

            val effectiveFec = when {
                localShaperActive -> FecMode.OFF // XOR FEC requires remote jiter-relay endpoint
                cfg.fecPolicy == FecPolicy.AUTO_ADAPTIVE -> baseDecision.fecMode
                cfg.fecPolicy == FecPolicy.FORCE_OFF -> FecMode.OFF
                cfg.fecPolicy == FecPolicy.FORCE_K2_LOW_LAT -> {
                    if (effectiveProfile == TrafficProfile.GAME) FecMode.XOR_K2_INTERLEAVED
                    else FecMode.OFF
                }
                else -> baseDecision.fecMode
            }

            currentFecMode = effectiveFec
            currentBgPacerRatio = baseDecision.bgPacerRatio

            if (localShaperActive) {
                localShaper.updatePacer(baseDecision.bgPacerRatio, pacerLinkMbps)
            } else if (relayClient.isConnected) {
                relayClient.syncPolicy(
                    profile = effectiveProfile,
                    fecMode = effectiveFec,
                    bgPacerRatio = baseDecision.bgPacerRatio,
                    estimatedLinkMbps = pacerLinkMbps,
                )
            }

            // Patch 1: effectiveRoute now reflects the true active Smart Hybrid decision (Mode B
            // Native vs Mode A Relay), while strictly preserving Full TUN & Privacy policies.
            val effectiveRoute = when {
                fullInternetTunnelActive && relayClient.isConnected -> RouteChoice.RELAY
                localShaperActive -> RouteChoice.NATIVE
                cfg.routingMode == RoutingMode.PRIVACY_ALWAYS_TUNNEL && relayClient.isConnected ->
                    RouteChoice.RELAY
                !cfg.hasCustomRelay() -> RouteChoice.NATIVE
                else -> baseDecision.selectedRoute
            }

            val relayDownLockdown = !localShaperActive && cfg.hasCustomRelay() &&
                (cfg.routingMode == RoutingMode.PRIVACY_ALWAYS_TUNNEL || fullInternetTunnelActive) &&
                cfg.failurePolicy == FailurePolicy.FAIL_CLOSED &&
                !relayClient.isConnected

            val sessionState = when {
                sample.networkType == "Offline" -> SessionState.DEGRADED
                relayDownLockdown -> SessionState.DEGRADED
                baseDecision.qualityState == QualityState.RED -> SessionState.DEGRADED
                else -> SessionState.ACTIVE
            }

            val relayStats = relayClient.stats()
            val localStats = localShaper.stats()

            val totalTx = if (localShaperActive) {
                maxOf(localTunTxCount.get(), localStats.txPackets)
            } else {
                maxOf(localTunTxCount.get(), relayStats.txPackets)
            }
            val totalRx = if (localShaperActive) localStats.rxPackets else relayStats.rxPackets

            val latestRttForChart = sample.rttMs ?: engineOut.srttMs
            val historySnapshot = synchronized(rttHistoryLock) {
                if (latestRttForChart != null && latestRttForChart.isFinite() && latestRttForChart > 0.0) {
                    if (rttHistoryWindow.size >= 60) {
                        rttHistoryWindow.removeFirst()
                    }
                    rttHistoryWindow.addLast(latestRttForChart)
                }
                rttHistoryWindow.toList()
            }

            val detail = buildString {
                if (sample.networkType == "Offline") {
                    append("No active internet (${cfg.failurePolicy.label})")
                } else if (relayDownLockdown) {
                    append("Relay unreachable · Fail-Closed lockdown active")
                } else if (localShaperActive) {
                    if (relayStandbyEnabled && relayStats.connected && relayStats.region != null) {
                        append("Smart Hybrid · Local Shaper (${relayStats.region} standby) · $detectionSource")
                    } else {
                        append("Local Shaper (${localStats.activeUdpFlows}u/${localStats.activeTcpFlows}t) · $detectionSource")
                    }
                } else if (persistentWarning != null && !relayStats.connected) {
                    append(persistentWarning)
                } else if (relayStats.connected && relayStats.region != null) {
                    if (fullInternetTunnelActive && relayStats.encrypted) {
                        append("AEAD Full Tunnel · ${relayStats.region} ($activeTunnelIp)")
                    } else if (relayStats.encrypted) {
                        append("AEAD Relay ${relayStats.region} · ${effectiveRoute.label}")
                    } else {
                        append("Relay ${relayStats.region} (Diag) · ${effectiveRoute.label}")
                    }
                } else if (cfg.hasCustomRelay()) {
                    append("Relay standby (${cfg.failurePolicy.label}) · Native fallback")
                } else {
                    append("Auto detection ($detectionSource) · ${effectiveProfile.displayName}")
                }
            }

            val updated = SessionSnapshot(
                sessionState = sessionState,
                qualityState = baseDecision.qualityState,
                qualityScore = baseDecision.qualityScore,
                srttMs = engineOut.srttMs,
                jitterMs = engineOut.jitterMs,
                bufferbloatMs = engineOut.bufferbloatMs,
                rtoMs = engineOut.rtoMs,
                lossPct = sample.lossPct,
                estimatedThroughputMbps = displayThroughputMbps,
                activeProfile = effectiveProfile,
                manualProfileOverride = manualProfileOverride,
                detectionSource = detectionSource,
                concurrentStreamingDetected = packetAssessment.concurrentStreaming,
                foregroundPackage = usageDetected.foregroundPackage,
                networkType = sample.networkType,
                fecMode = effectiveFec,
                bgPacerRatio = baseDecision.bgPacerRatio,
                selectedRoute = effectiveRoute,
                engineRuntimeLabel = runtimeLabel,
                backendSummary = cfg.summaryLabel(),
                controlPlaneActive = controlPlaneActive,
                localShaperActive = localShaperActive,
                localActiveFlows = localStats.activeFlows,
                localPacedBytes = localStats.pacedBackgroundBytes,
                relayConnected = relayStats.connected,
                relayEncrypted = relayStats.encrypted,
                relayNativeAead = relayClient.isNativeAeadActive,
                relayConnectDiag = if (relayStats.connected) null else relayConnectDiag,
                fullInternetTunnelActive = fullInternetTunnelActive,
                assignedTunnelIp = if (fullInternetTunnelActive) activeTunnelIp else relayStats.assignedIpv4,
                relayRegion = relayStats.region,
                relayRttMs = relayProbe?.rttMs ?: relayStats.relayRttMs,
                relayLeg1RttMs = relayProbe?.leg1RttMs ?: relayStats.relayLeg1RttMs,
                relayLeg2RttMs = relayProbe?.leg2EgressRttMs ?: relayStats.relayLeg2RttMs,
                hybridSwitchCount = hybridArbiter.switchCount,
                tunTxPackets = totalTx,
                tunRxPackets = totalRx,
                fecRecoveredPackets = relayStats.fecRecoveredTotal,
                rttHistoryMs = historySnapshot,
                lastSampleTimestampMs = SystemClock.elapsedRealtime(),
                statusDetail = detail,
                reasonCodes = baseDecision.reasonCodes,
            )

            SessionStore.update { updated }
            statusNotification.updateIfAllowed(updated)

            val screenInteractive = networkMonitor.isScreenInteractive()
            val nextDelayMs = computeAdaptiveProbeDelayMs(
                screenInteractive = screenInteractive,
                qualityState = baseDecision.qualityState,
            )
            if (screenInteractive) {
                delay(nextDelayMs)
            } else {
                // Sleep in 1 s slices when screen is off so unlocking resumes live probing promptly
                // while keeping background wakeups inside the 10 s EWMA freshness window.
                var remainingMs = nextDelayMs
                while (remainingMs > 0L && serviceScope.isActive && isRunning) {
                    val slice = minOf(remainingMs, SCREEN_OFF_WAKE_CHECK_MS)
                    delay(slice)
                    remainingMs -= slice
                    if (networkMonitor.isScreenInteractive()) {
                        break
                    }
                }
            }
        }
    }

    private fun recordBaselineSample(
        window: ArrayDeque<Pair<Long, Double>>,
        timestampMs: Long,
        rttMs: Double,
    ) {
        if (!rttMs.isFinite() || rttMs <= 0.0) return
        window.addLast(timestampMs to rttMs)
        val cutoff = timestampMs - BASELINE_ROLLING_WINDOW_MS
        while (window.isNotEmpty() && window.first().first < cutoff) {
            window.removeFirst()
        }
    }

    private fun computeAdaptiveProbeDelayMs(
        screenInteractive: Boolean,
        qualityState: QualityState,
    ): Long {
        if (!screenInteractive) {
            return 8_000L
        }
        return when (qualityState) {
            QualityState.GREEN -> 2_000L
            QualityState.YELLOW -> 1_000L
            QualityState.RED, QualityState.UNKNOWN -> 750L
        }
    }

    private fun promoteToForeground(snapshot: SessionSnapshot) {
        val notification = statusNotification.build(snapshot)
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(
            this,
            StatusNotification.NOTIFICATION_ID,
            notification,
            fgsType,
        )
    }

    private fun stopSession() {
        stopSessionInternal(callStopSelf = true)
    }

    private fun stopSessionInternal(callStopSelf: Boolean, keepForeground: Boolean = false) {
        isRunning = false
        fullInternetTunnelActive = false
        localShaperActive = false
        relayStandbyEnabled = false
        controlPlaneActive = false
        relayConnectDiag = null
        hybridArbiter.reset()
        sessionJob?.cancel()
        sessionJob = null
        stopPhysicalNetworkDiscoveryAndProbes()
        networkMonitor.stopObservingNetwork()
        trafficAutoProfileDetector.reset()
        uidFlowClassifier.clearCache()
        appContextDetector.reset()
        synchronized(rttHistoryLock) { rttHistoryWindow.clear() }

        localShaper.stop()

        // Send authenticated/plain GOODBYE so the Relay Edge wipes RAM session immediately
        relayClient.disconnect(sendGoodbye = true)

        synchronized(tunWriteLock) {
            try {
                tunOutStream?.close()
            } catch (_: Exception) {
                // Ignore close error
            }
            tunOutStream = null
        }

        try {
            tunInterface?.close()
        } catch (_: Exception) {
            // Safe idempotent close
        }
        tunInterface = null

        stopTunDataPlaneThread()

        synchronized(engineLock) {
            engineAdapter?.close()
            engineAdapter = null
        }
        manualProfileOverride = null

        if (!keepForeground) {
            SessionStore.clear()
            statusNotification.cancel()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }

        if (callStopSelf) {
            stopSelf()
        }
    }

    companion object {
        const val ACTION_START = "com.jiter.app.action.START"
        const val ACTION_STOP = "com.jiter.app.action.STOP"
        const val ACTION_SET_PROFILE_OVERRIDE = "com.jiter.app.action.SET_PROFILE_OVERRIDE"
        const val ACTION_RELOAD_CONFIG = "com.jiter.app.action.RELOAD_CONFIG"
        const val EXTRA_PROFILE_NAME = "extra_profile_name"
        private const val DEFAULT_TUN_IPV4 = "10.77.0.2"
        private const val LOCAL_SHAPER_MTU = 1500
        private const val DOWNLINK_STAT_BATCH_PACKETS = 16
        private const val STARTUP_PARALLEL_PROBES = 2
        private const val PHYSICAL_ROUTE_PROBE_INTERVAL_MS = 3_000L
        private const val STARTUP_PARALLEL_PROBE_GAP_MS = 100L
        private const val STANDBY_RECONNECT_BACKOFF_MS = 15_000L
        private const val STARTUP_WARMUP_EXTRA_PROBES = 2
        private const val STARTUP_WARMUP_INTERVAL_MS = 150L
        private const val SCREEN_OFF_WAKE_CHECK_MS = 1_000L
        private const val HIGH_THROUGHPUT_PROOF_MBPS = 25.0
        private const val BASELINE_ROLLING_WINDOW_MS = 90_000L
        private const val STEADY_BASELINE_MIN_SPAN_MS = 30_000L
        private const val STEADY_BASELINE_MIN_STREAK = 15
        private const val STEADY_BASELINE_MAX_JITTER_MS = 6.0
        private const val STEADY_BASELINE_MIN_BLOAT_MS = 10.0
        private const val STEADY_BASELINE_MAX_WINDOW_SPREAD_MS = 6.0

        /**
         * Stage 6.3 Link-Capacity Resolver for Formula #1 Quality Scoring:
         * Separates actual physical link capacity (`NetworkCapabilities.linkDownstreamBandwidthKbps`)
         * from low passive app usage (online gaming ~0.15 Mbps, browsing ~0.2 Mbps, YouTube 1080p ~3 Mbps)
         * so healthy Wi-Fi/4G links NEVER get falsely penalized as congested or starved!
         *
         * Observed throughput is only used as a proven LOWER BOUND (raising capacity upward if real
         * transfers exceed the OS estimate, or proving a >= 25 Mbps link when OS capacity is unavailable).
         */
        internal fun resolveScorerBandwidthMbps(
            linkCapacityMbps: Double?,
            observedThroughputMbps: Double?,
        ): Double? {
            val cleanCap = linkCapacityMbps?.takeIf { it.isFinite() && it > 0.0 }
            val cleanObs = observedThroughputMbps?.takeIf { it.isFinite() && it > 0.0 }
            return when {
                cleanCap != null -> if (cleanObs != null) maxOf(cleanCap, cleanObs) else cleanCap
                cleanObs != null && cleanObs >= HIGH_THROUGHPUT_PROOF_MBPS -> cleanObs
                else -> null
            }
        }

        /**
         * Detects permanent calm ISP route / 4G cell-tower baseline shifts (low jitter, 0% loss,
         * and tight RTT spread across the rolling window for >= 30 s) so `min_rtt` recalibrates
         * cleanly without ever masking real active bufferbloat.
         */
        internal fun shouldRecalibrateSteadyBaseline(
            bloatMs: Double,
            srttMs: Double,
            jitterMs: Double,
            lossPct: Double,
            steadyStreak: Int,
            windowSpanMs: Long,
            windowMinRttMs: Double,
        ): Boolean =
            bloatMs >= STEADY_BASELINE_MIN_BLOAT_MS &&
                jitterMs < STEADY_BASELINE_MAX_JITTER_MS &&
                lossPct == 0.0 &&
                steadyStreak >= STEADY_BASELINE_MIN_STREAK &&
                windowSpanMs >= STEADY_BASELINE_MIN_SPAN_MS &&
                windowMinRttMs.isFinite() &&
                windowMinRttMs > 0.0 &&
                (srttMs - windowMinRttMs) <= STEADY_BASELINE_MAX_WINDOW_SPREAD_MS

        /**
         * Stage 6.2 Auto-Profile Precedence:
         *   1. Manual pill / Developer override
         *   2. Foreground app (`UsageStats`) when recognized — immediately follows the app
         *      actually on screen (`Browser`, `Social`, `Streaming`, `Download`, `Game`) without
         *      being hijacked by minimized background apps, while upgrading `Browser` -> `Download`
         *      during sustained in-browser bulk file downloads.
         *   3. Zero-permission live packet/UID activity fallback (for users without Usage Access
         *      or unrecognized foreground apps — immune to DNS/TCP-ACK `GAME` false positives).
         *   4. Safe Balanced standby
         */
        internal fun resolveEffectiveProfile(
            manualOverride: TrafficProfile?,
            usageDetected: DetectedContext,
            packetAssessment: AutoProfileAssessment,
        ): Pair<TrafficProfile, String> = when {
            manualOverride != null -> manualOverride to "Manual"
            usageDetected.hasUsagePermission &&
                usageDetected.profile != TrafficProfile.SAFE_BALANCED -> {
                if (usageDetected.profile == TrafficProfile.BROWSER &&
                    packetAssessment.detectedFromPackets &&
                    packetAssessment.profile == TrafficProfile.DOWNLOAD
                ) {
                    TrafficProfile.DOWNLOAD to "Packet UID"
                } else {
                    usageDetected.profile to "App Usage"
                }
            }
            packetAssessment.detectedFromPackets ->
                packetAssessment.profile to "Packet UID"
            else -> TrafficProfile.SAFE_BALANCED to "Standby"
        }
    }
}
