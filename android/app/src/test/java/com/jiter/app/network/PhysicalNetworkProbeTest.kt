package com.jiter.app.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PhysicalNetworkProbeTest {
    @Test
    fun accumulatorCalculatesRfc6298SmoothedRttAndVariation() {
        val accumulator = ProbeAccumulator()
        val first = accumulator.record(7L, true, 40.0, 1_000L)
        assertEquals(40.0, first.srttMs!!, 0.0001)
        assertEquals(20.0, first.jitterMs!!, 0.0001)

        val second = accumulator.record(7L, true, 48.0, 2_000L)
        assertEquals(41.0, second.srttMs!!, 0.0001)
        assertEquals(17.0, second.jitterMs!!, 0.0001)
        assertEquals(0.0, second.probeFailurePct!!, 0.0001)
    }

    @Test
    fun failedProbesAffectRollingFailureWindowButDoNotInventRtt() {
        val accumulator = ProbeAccumulator(windowSize = 4)
        val first = accumulator.record(9L, false, null, 1_000L)
        assertNull(first.srttMs)
        assertNull(first.jitterMs)
        assertEquals(100.0, first.probeFailurePct!!, 0.0001)

        accumulator.record(9L, true, 30.0, 2_000L)
        accumulator.record(9L, false, null, 3_000L)
        val fourth = accumulator.record(9L, true, 32.0, 4_000L)
        assertEquals(50.0, fourth.probeFailurePct!!, 0.0001)
        assertEquals(4, fourth.sampleCount)
        assertEquals(2, fourth.successfulSamples)
    }

    @Test
    fun rollingWindowDropsOldOutcomes() {
        val accumulator = ProbeAccumulator(windowSize = 3)
        accumulator.record(1L, false, null, 1L)
        accumulator.record(1L, true, 20.0, 2L)
        accumulator.record(1L, true, 21.0, 3L)
        val latest = accumulator.record(1L, true, 22.0, 4L)
        assertEquals(0.0, latest.probeFailurePct!!, 0.0001)
        assertEquals(4, latest.sampleCount)
    }

    @Test
    fun snapshotMarksLatestAttemptAndRouteIdentity() {
        val accumulator = ProbeAccumulator()
        accumulator.record(42L, true, 25.0, 100L)
        val snapshot = accumulator.snapshot(42L)
        assertEquals(42L, snapshot.routeId)
        assertEquals(100L, snapshot.lastProbeMs)
        assertTrue(snapshot.lastProbeSucceeded)
        assertNotNull(snapshot.probeFailurePct)
        assertFalse(snapshot.probeFailurePct!! > 0.0)
    }
}
