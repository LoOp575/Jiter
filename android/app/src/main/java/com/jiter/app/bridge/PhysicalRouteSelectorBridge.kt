package com.jiter.app.bridge

import com.jiter.app.engine.TrafficProfile
import com.jiter.app.network.NetworkCandidate
import com.jiter.app.network.PhysicalRouteProbeSnapshot

/** Result from Rust's physical route selector. Informational only; never applies a route. */
data class PhysicalRouteSelection(
    val selectedRouteId: Long?,
    val switched: Boolean,
    val reasonCode: Int,
    val selectedCost: Double?,
    val qualityScore: Double?,
    val confidence: Double,
    val evaluatedCandidateCount: Int,
)

class PhysicalRouteSelectorBridge : AutoCloseable {
    private var handle: Long = if (NativeEngineBridge.hasRustMathEngine) {
        NativeEngineBridge.nativeCreatePhysicalRouteSelector()
    } else {
        0L
    }

    val isAvailable: Boolean
        get() = handle != 0L

    @Synchronized
    fun select(
        candidates: List<NetworkCandidate>,
        snapshots: Map<Long, PhysicalRouteProbeSnapshot>,
        profile: TrafficProfile,
        nowMs: Long,
    ): PhysicalRouteSelection? {
        if (handle == 0L || candidates.size > MAX_CANDIDATES) return null

        val ids = LongArray(candidates.size)
        val flags = IntArray(candidates.size)
        val metrics = DoubleArray(candidates.size * METRICS_PER_ROUTE)
        val sampleCounts = IntArray(candidates.size)
        val lastProbeMs = LongArray(candidates.size)

        candidates.forEachIndexed { index, candidate ->
            val snapshot = snapshots[candidate.networkHandle]
            ids[index] = candidate.networkHandle

            var routeFlags = 0
            if (candidate.isPotentialRoute) routeFlags = routeFlags or FLAG_AVAILABLE
            if (candidate.isValidated) routeFlags = routeFlags or FLAG_VALIDATED
            if (candidate.isVpn) routeFlags = routeFlags or FLAG_VPN
            // No packet-loss, bufferbloat, or active-throughput metric is fabricated here.
            flags[index] = routeFlags

            val offset = index * METRICS_PER_ROUTE
            metrics[offset + 0] = -1.0 // packet loss unknown
            metrics[offset + 1] = -1.0 // bufferbloat unknown
            metrics[offset + 2] = -1.0 // active bandwidth unknown
            metrics[offset + 3] = snapshot?.srttMs ?: -1.0
            metrics[offset + 4] = snapshot?.jitterMs ?: -1.0
            metrics[offset + 5] = snapshot?.probeFailurePct ?: 100.0

            sampleCounts[index] = snapshot?.sampleCount ?: 0
            lastProbeMs[index] = snapshot?.lastProbeMs ?: 0L
        }

        val outLongs = LongArray(6)
        val outDoubles = DoubleArray(3)
        val ok = NativeEngineBridge.nativeSelectPhysicalRoutes(
            handle = handle,
            routeIds = ids,
            flags = flags,
            metrics = metrics,
            sampleCounts = sampleCounts,
            lastProbeMs = lastProbeMs,
            profileId = profile.ordinal,
            nowMs = nowMs,
            maxMetricAgeMs = MAX_METRIC_AGE_MS,
            outLongs = outLongs,
            outDoubles = outDoubles,
        )
        if (!ok) return null

        return PhysicalRouteSelection(
            selectedRouteId = if (outLongs[0] != 0L) outLongs[3] else null,
            switched = outLongs[1] != 0L,
            reasonCode = outLongs[2].toInt(),
            selectedCost = outDoubles[0].takeIf { it >= 0.0 },
            qualityScore = outDoubles[1].takeIf { it >= 0.0 },
            confidence = outDoubles[2],
            evaluatedCandidateCount = outLongs[4].toInt(),
        )
    }

    @Synchronized
    override fun close() {
        if (handle != 0L) {
            NativeEngineBridge.nativeDestroyPhysicalRouteSelector(handle)
            handle = 0L
        }
    }

    companion object {
        private const val MAX_CANDIDATES = 32
        private const val METRICS_PER_ROUTE = 6
        private const val MAX_METRIC_AGE_MS = 10_000L
        private const val FLAG_AVAILABLE = 1 shl 0
        private const val FLAG_VALIDATED = 1 shl 1
        private const val FLAG_VPN = 1 shl 2
    }
}
