package com.jiter.app.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.os.PowerManager
import android.os.SystemClock
import java.net.InetSocketAddress
import java.net.Socket

data class ProbeSample(
    val timestampMs: Long,
    val rttMs: Double?,
    val lossPct: Double,
    val estimatedThroughputMbps: Double?,
    val networkType: String,
    val linkCapacityMbps: Double? = null,
    val recentFailures: Int = 0,
)

/**
 * Lightweight network sensor:
 *  - Tracks active transport (Wi-Fi / Mobile / Offline) via ConnectivityManager
 *  - Measures bounded TCP handshake RTT (using optional VpnService.protect hook)
 *  - Tracks rolling probe loss window without treating timeouts as 0 ms
 *  - Estimates passive throughput via TrafficStats deltas (zero active speedtest waste)
 *  - Exposes screen-interactive state for cellular radio battery backoff
 */
class NetworkMonitor(
    private val context: Context,
    initialProbeHost: String = DEFAULT_PROBE_HOST,
    initialProbePort: Int = DEFAULT_PROBE_PORT,
    private val probeTimeoutMs: Int = DEFAULT_PROBE_TIMEOUT_MS,
) {
    @Volatile
    private var probeHost: String = initialProbeHost

    @Volatile
    private var probePort: Int = initialProbePort

    fun updateProbeEndpoint(host: String, port: Int) {
        val cleanHost = host.trim().ifEmpty { DEFAULT_PROBE_HOST }
        val cleanPort = port.coerceIn(1, 65535)
        if (cleanHost != probeHost || cleanPort != probePort) {
            probeHost = cleanHost
            probePort = cleanPort
            synchronized(recentProbes) {
                recentProbes.clear()
            }
        }
    }
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val powerManager =
        context.getSystemService(Context.POWER_SERVICE) as PowerManager

    @Volatile
    private var currentNetworkType: String = queryActiveNetworkType()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val recentProbes = ArrayDeque<Boolean>(LOSS_WINDOW_SIZE)

    private var lastTrafficBytes: Long = -1L
    private var lastTrafficElapsedMs: Long = -1L

    fun startObservingNetwork(onNetworkChanged: (newType: String) -> Unit) {
        stopObservingNetwork()
        currentNetworkType = queryActiveNetworkType()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val next = transportName(caps)
                if (next != currentNetworkType) {
                    currentNetworkType = next
                    onNetworkChanged(next)
                }
            }

            override fun onLost(network: Network) {
                val next = queryActiveNetworkType()
                if (next != currentNetworkType) {
                    currentNetworkType = next
                    onNetworkChanged(next)
                }
            }
        }
        networkCallback = cb
        try {
            connectivityManager.registerDefaultNetworkCallback(cb)
        } catch (_: Exception) {
            // Best-effort; falls back to direct capability query during probe
        }
    }

    fun stopObservingNetwork() {
        networkCallback?.let { cb ->
            try {
                connectivityManager.unregisterNetworkCallback(cb)
            } catch (_: Exception) {
                // Ignore if already unregistered
            }
        }
        networkCallback = null
        synchronized(recentProbes) {
            recentProbes.clear()
        }
        lastTrafficBytes = -1L
        lastTrafficElapsedMs = -1L
    }

    fun isScreenInteractive(): Boolean = powerManager.isInteractive

    fun getNetworkType(): String {
        val active = queryActiveNetworkType()
        currentNetworkType = active
        return active
    }

    /**
     * Runs a single bounded probe on a background dispatcher.
     * `socketProtector` should invoke `VpnService.protect(socket)` when measuring
     * baseline connectivity outside the TUN interface.
     */
    fun runProbe(socketProtector: ((Socket) -> Boolean)? = null): ProbeSample {
        val nowMs = SystemClock.elapsedRealtime()
        val netType = getNetworkType()
        val passiveMbps = samplePassiveThroughputMbps(nowMs)
        val linkCapMbps = queryLinkCapacityMbps()

        if (netType == "Offline") {
            val (loss, recentDrops) = recordProbeOutcome(success = false)
            return ProbeSample(
                timestampMs = nowMs,
                rttMs = null,
                lossPct = loss,
                estimatedThroughputMbps = null,
                networkType = netType,
                linkCapacityMbps = null,
                recentFailures = recentDrops,
            )
        }

        val host = probeHost
        val port = probePort
        var rttMs = measureTcpConnectRttMs(host, port, probeTimeoutMs, socketProtector)
        // If using the default 1.1.1.1:443 endpoint and a single SYN hiccups or gets rate-limited,
        // verify once against secondary 8.8.8.8:443 so single-anycast blips never fake network loss.
        if (rttMs == null && host == DEFAULT_PROBE_HOST && port == DEFAULT_PROBE_PORT) {
            rttMs = measureTcpConnectRttMs(
                host = FALLBACK_PROBE_HOST,
                port = FALLBACK_PROBE_PORT,
                timeoutMs = FALLBACK_PROBE_TIMEOUT_MS,
                socketProtector = socketProtector,
            )
        }
        val (loss, recentDrops) = recordProbeOutcome(success = rttMs != null)
        return ProbeSample(
            timestampMs = nowMs,
            rttMs = rttMs,
            lossPct = loss,
            estimatedThroughputMbps = passiveMbps,
            networkType = netType,
            linkCapacityMbps = linkCapMbps,
            recentFailures = recentDrops,
        )
    }

    private fun measureTcpConnectRttMs(
        host: String,
        port: Int,
        timeoutMs: Int,
        socketProtector: ((Socket) -> Boolean)?,
    ): Double? {
        val socket = Socket()
        return try {
            socket.tcpNoDelay = true
            socketProtector?.invoke(socket)
            val startNs = System.nanoTime()
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            val elapsedNs = System.nanoTime() - startNs
            val rttMs = elapsedNs / 1_000_000.0
            if (rttMs.isFinite() && rttMs > 0.0) rttMs else null
        } catch (_: Exception) {
            null
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
                // Ignore close error
            }
        }
    }

    private fun recordProbeOutcome(success: Boolean): Pair<Double, Int> = synchronized(recentProbes) {
        if (recentProbes.size >= LOSS_WINDOW_SIZE) {
            recentProbes.removeFirst()
        }
        recentProbes.addLast(success)
        val loss = computeWindowLossPct(recentProbes, LOSS_WINDOW_SIZE)
        val recentDrops = countRecentFailures(recentProbes, RECENT_FAILURE_WINDOW)
        loss to recentDrops
    }

    private fun samplePassiveThroughputMbps(nowElapsedMs: Long): Double? {
        val rx = TrafficStats.getTotalRxBytes()
        val tx = TrafficStats.getTotalTxBytes()
        if (rx == TrafficStats.UNSUPPORTED.toLong() || tx == TrafficStats.UNSUPPORTED.toLong()) {
            return null
        }
        val total = rx + tx
        val prevBytes = lastTrafficBytes
        val prevMs = lastTrafficElapsedMs
        lastTrafficBytes = total
        lastTrafficElapsedMs = nowElapsedMs

        if (prevBytes < 0L || prevMs < 0L || nowElapsedMs <= prevMs || total < prevBytes) {
            return null
        }
        val deltaBytes = total - prevBytes
        val deltaSec = (nowElapsedMs - prevMs) / 1000.0
        val mbps = (deltaBytes * 8.0) / deltaSec / 1_000_000.0
        // Ignore near-zero idle readings so bandwidth scorer does not mistake idle for congestion
        return if (mbps >= 0.05) mbps else null
    }

    @Suppress("DEPRECATION")
    private fun queryLinkCapacityMbps(): Double? {
        return try {
            val active = connectivityManager.activeNetwork ?: return null
            val activeCaps = connectivityManager.getNetworkCapabilities(active)
            if (activeCaps != null && !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                return extractSaneDownstreamMbps(activeCaps)
            }
            // When activeNetwork carries TRANSPORT_VPN, inspect the underlying physical transport
            // so we obtain real Wi-Fi / Cellular link capability instead of VPN sentinel values.
            var bestMbps: Double? = null
            for (net in connectivityManager.allNetworks) {
                val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val mbps = extractSaneDownstreamMbps(caps) ?: continue
                if (bestMbps == null || mbps > bestMbps) {
                    bestMbps = mbps
                }
            }
            bestMbps ?: activeCaps?.let { extractSaneDownstreamMbps(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun extractSaneDownstreamMbps(caps: NetworkCapabilities): Double? {
        val kbps = caps.linkDownstreamBandwidthKbps
        if (kbps !in 1..MAX_SANE_LINK_KBPS) return null
        return kbps / 1000.0
    }

    private fun queryActiveNetworkType(): String {
        val active = connectivityManager.activeNetwork ?: return "Offline"
        val caps = connectivityManager.getNetworkCapabilities(active) ?: return "Offline"
        return transportName(caps)
    }

    private fun transportName(caps: NetworkCapabilities): String = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Mobile"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
        else -> "Other"
    }

    companion object {
        const val DEFAULT_PROBE_HOST = "1.1.1.1"
        const val DEFAULT_PROBE_PORT = 443
        const val FALLBACK_PROBE_HOST = "8.8.8.8"
        const val FALLBACK_PROBE_PORT = 443
        const val DEFAULT_PROBE_TIMEOUT_MS = 1_500
        const val FALLBACK_PROBE_TIMEOUT_MS = 1_200
        const val LOSS_WINDOW_SIZE = 25
        const val RECENT_FAILURE_WINDOW = 6
        private const val MAX_SANE_LINK_KBPS = 10_000_000 // 10 Gbps upper sanity bound

        internal fun countRecentFailures(
            outcomes: List<Boolean>,
            tailSize: Int = RECENT_FAILURE_WINDOW,
        ): Int {
            if (outcomes.isEmpty() || tailSize <= 0) return 0
            val start = (outcomes.size - tailSize).coerceAtLeast(0)
            var drops = 0
            for (i in start until outcomes.size) {
                if (!outcomes[i]) drops += 1
            }
            return drops
        }

        /**
         * Computes rolling probe loss percentage over `windowSize` (default 25):
         *   - 0 failures -> 0.0%
         *   - 1 isolated blip -> 1/25 = 4.0% (below the 5.0% critical-loss hard veto even on
         *     early startup samples, preventing false RED/YELLOW flashes on healthy links)
         *   - 2+ failures -> exact `failed / size` (e.g. 2/25 = 8.0%, 2/2 = 100%) so genuine
         *     network loss trips the critical-loss guardrail immediately.
         */
        internal fun computeWindowLossPct(
            outcomes: Collection<Boolean>,
            windowSize: Int = LOSS_WINDOW_SIZE,
        ): Double {
            if (outcomes.isEmpty()) return 0.0
            val failed = outcomes.count { !it }
            if (failed == 0) return 0.0
            val denom = if (failed == 1 && outcomes.size < windowSize) {
                windowSize
            } else {
                outcomes.size
            }
            return (failed * 100.0) / denom
        }
    }
}
