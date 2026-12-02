package com.jiter.app.network

import android.net.Network
import android.os.SystemClock
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * Measures a physical Android Network independently of the VPN's default route.
 *
 * The socket is protected from the VPN first, then explicitly bound to [network].
 * DNS resolution is also performed through that Network. This class is measurement-only:
 * it does not redirect TUN packets or change the active route.
 */
class PhysicalNetworkProbe(
    private val nowMs: () -> Long = { SystemClock.elapsedRealtime() },
) {
    private val accumulators = ConcurrentHashMap<Long, ProbeAccumulator>()

    fun probe(
        network: Network,
        routeId: Long,
        host: String,
        port: Int,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        protectSocket: (Socket) -> Boolean,
    ): PhysicalRouteProbeSnapshot {
        require(host.isNotBlank()) { "Probe host must not be blank" }
        require(port in 1..65535) { "Probe port must be between 1 and 65535" }
        require(timeoutMs in 100..10_000) { "Probe timeout must be between 100 and 10000 ms" }

        val startedAt = nowMs()
        val rtt = try {
            measureTcpConnect(network, host, port, timeoutMs, protectSocket)
        } catch (_: Exception) {
            null
        }
        val completedAt = nowMs().coerceAtLeast(startedAt)
        val accumulator = accumulators.computeIfAbsent(routeId) { ProbeAccumulator() }
        return accumulator.record(
            routeId = routeId,
            success = rtt != null,
            rttMs = rtt,
            timestampMs = completedAt,
        )
    }

    fun snapshot(routeId: Long): PhysicalRouteProbeSnapshot? =
        accumulators[routeId]?.snapshot(routeId)

    fun remove(routeId: Long) {
        accumulators.remove(routeId)
    }

    fun clear() {
        accumulators.clear()
    }

    private fun measureTcpConnect(
        network: Network,
        host: String,
        port: Int,
        timeoutMs: Int,
        protectSocket: (Socket) -> Boolean,
    ): Double {
        // Resolve using this exact physical Network, not the process default/VPN network.
        val address = network.getAllByName(host).firstOrNull()
            ?: throw IOException("No address resolved on selected network")

        Socket().use { socket ->
            if (!protectSocket(socket)) {
                throw IOException("VpnService.protect rejected physical probe socket")
            }
            network.bindSocket(socket)
            socket.tcpNoDelay = true
            val startedNs = System.nanoTime()
            socket.connect(InetSocketAddress(address, port), timeoutMs)
            val elapsedMs = (System.nanoTime() - startedNs) / 1_000_000.0
            if (!elapsedMs.isFinite() || elapsedMs <= 0.0) {
                throw IOException("Invalid TCP connect RTT")
            }
            return elapsedMs
        }
    }

    companion object {
        const val DEFAULT_TIMEOUT_MS = 1_200
        const val LOSS_WINDOW_SIZE = 25
    }
}

data class PhysicalRouteProbeSnapshot(
    val routeId: Long,
    /** Smoothed TCP connect RTT in milliseconds. */
    val srttMs: Double?,
    /** RFC 6298-style smoothed RTT variation in milliseconds. */
    val jitterMs: Double?,
    /**
     * Rolling TCP probe failure percentage. This is a reachability proxy, not a
     * packet-level loss measurement; TCP connect failures can have other causes.
     */
    val probeFailurePct: Double?,
    val sampleCount: Int,
    val successfulSamples: Int,
    val lastProbeMs: Long,
    val lastProbeSucceeded: Boolean,
)

internal class ProbeAccumulator(
    private val windowSize: Int = PhysicalNetworkProbe.LOSS_WINDOW_SIZE,
) {
    private val outcomes = ArrayDeque<Boolean>(windowSize)
    private var sampleCount = 0
    private var successfulSamples = 0
    private var srttMs: Double? = null
    private var rttVarMs: Double? = null
    private var lastProbeMs = 0L
    private var lastProbeSucceeded = false

    @Synchronized
    fun record(
        routeId: Long,
        success: Boolean,
        rttMs: Double?,
        timestampMs: Long,
    ): PhysicalRouteProbeSnapshot {
        sampleCount += 1
        lastProbeMs = timestampMs
        lastProbeSucceeded = success

        if (outcomes.size >= windowSize) outcomes.removeFirst()
        outcomes.addLast(success)

        if (success && rttMs != null && rttMs.isFinite() && rttMs > 0.0) {
            successfulSamples += 1
            val previousSrtt = srttMs
            val previousVar = rttVarMs
            if (previousSrtt == null || previousVar == null) {
                srttMs = rttMs
                rttVarMs = rttMs / 2.0
            } else {
                val error = kotlin.math.abs(previousSrtt - rttMs)
                rttVarMs = 0.75 * previousVar + 0.25 * error
                srttMs = 0.875 * previousSrtt + 0.125 * rttMs
            }
        }
        return snapshot(routeId)
    }

    @Synchronized
    fun snapshot(routeId: Long): PhysicalRouteProbeSnapshot {
        val failures = outcomes.count { !it }
        val lossPct = if (outcomes.isEmpty()) null
        else failures.toDouble() / outcomes.size.toDouble() * 100.0
        return PhysicalRouteProbeSnapshot(
            routeId = routeId,
            srttMs = srttMs,
            jitterMs = rttVarMs,
            probeFailurePct = lossPct,
            sampleCount = sampleCount,
            successfulSamples = successfulSamples,
            lastProbeMs = lastProbeMs,
            lastProbeSucceeded = lastProbeSucceeded,
        )
    }
}
