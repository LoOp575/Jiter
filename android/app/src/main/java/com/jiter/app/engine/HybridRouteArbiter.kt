package com.jiter.app.engine

import com.jiter.app.config.FailurePolicy
import com.jiter.app.config.RoutingMode
import com.jiter.app.config.TunnelScope
import java.util.Locale

data class StartupRouteDecision(
    val chosenRoute: RouteChoice,
    val nativeScoreQ: Double?,
    val relayScoreQ: Double?,
    val reason: String,
)

data class HybridSwitchDecision(
    val activeRoute: RouteChoice,
    val targetRoute: RouteChoice,
    val shouldHotSwitch: Boolean,
    val nativeScoreQ: Double?,
    val relayScoreQ: Double?,
    val reason: String,
)

/**
 * Stage 6.6 Smart Hybrid Route Arbiter (Patches 1 + 2b + 3 + 4 + 5).
 *
 * Performs explicit directional Formula #1 (`LinearCostScorer`) comparison between
 * Direct Native ISP (`Mode B: Local Traffic Shaper`) and Full 2-Hop Encrypted Relay
 * (`Mode A: Full AEAD Relay`, measuring `Leg 1 + Leg 2` when advertised by Patch 5).
 *
 * Guardrails verified by closed-loop simulation:
 *   1. Recent-window loss filter (last 6 probes): isolated single blips NEVER trip
 *      critical-loss hard vetoes or trigger disruptive mid-match TUN hot-switches.
 *   2. Asymmetric hysteresis (`+10.0 pts` to escalate Native -> Relay; `+6.0 pts` to
 *      return Relay -> Native) + `3` consecutive confirmation ticks + `25 s` cooldown.
 *   3. Session-safety locks: never disrupt a healthy GREEN `GAME` session or healthy
 *      active `DOWNLOAD` session; always honor explicit `FULL_INTERNET_TUNNEL` or
 *      `PRIVACY_ALWAYS_TUNNEL` policies.
 */
class HybridRouteArbiter(
    private val startupRelayMarginPts: Double = DEFAULT_STARTUP_RELAY_MARGIN_PTS,
    private val escalateToRelayMarginPts: Double = DEFAULT_ESCALATE_MARGIN_PTS,
    private val returnToNativeMarginPts: Double = DEFAULT_RETURN_MARGIN_PTS,
    private val switchCooldownMs: Long = DEFAULT_SWITCH_COOLDOWN_MS,
    private val confirmTicksRequired: Int = DEFAULT_CONFIRM_TICKS,
) {
    var activeRoute: RouteChoice = RouteChoice.NATIVE
        private set

    private var lastSwitchMs: Long = -switchCooldownMs
    private var pendingTarget: RouteChoice? = null
    private var confirmStreak: Int = 0
    var switchCount: Int = 0
        private set

    fun reset(initialRoute: RouteChoice = RouteChoice.NATIVE, nowMs: Long = 0L) {
        activeRoute = initialRoute
        lastSwitchMs = nowMs
        pendingTarget = null
        confirmStreak = 0
        switchCount = 0
    }

    /**
     * Patch 2b: Startup Probe-Before-Commit decision before calling `establishTun()`.
     */
    fun decideStartupRoute(
        tunnelScope: TunnelScope,
        routingMode: RoutingMode,
        profile: TrafficProfile,
        nativeMetrics: RouteMetrics?,
        relayMetrics: RouteMetrics?,
        relayAvailable: Boolean,
        nativeBandwidthMbps: Double?,
        relayBandwidthMbps: Double? = null,
        nowMs: Long = 0L,
    ): StartupRouteDecision {
        // Respect explicit Privacy / Full Tunnel scopes strictly
        if (tunnelScope == TunnelScope.FULL_INTERNET_TUNNEL ||
            routingMode == RoutingMode.PRIVACY_ALWAYS_TUNNEL
        ) {
            reset(initialRoute = RouteChoice.RELAY, nowMs = nowMs)
            return StartupRouteDecision(
                chosenRoute = RouteChoice.RELAY,
                nativeScoreQ = null,
                relayScoreQ = null,
                reason = "Full/Privacy tunnel policy",
            )
        }

        if (tunnelScope == TunnelScope.LOCAL_SHAPER_ONLY || !relayAvailable || relayMetrics == null) {
            reset(initialRoute = RouteChoice.NATIVE, nowMs = nowMs)
            return StartupRouteDecision(
                chosenRoute = RouteChoice.NATIVE,
                nativeScoreQ = null,
                relayScoreQ = null,
                reason = if (tunnelScope == TunnelScope.LOCAL_SHAPER_ONLY) {
                    "Local Shaper policy"
                } else {
                    "Relay unavailable"
                },
            )
        }

        val relayScore = LinearCostScorer.evaluate(
            srttMs = relayMetrics.srttMs,
            jitterMs = relayMetrics.jitterMs,
            lossPct = relayMetrics.lossPct,
            bufferbloatMs = relayMetrics.bufferbloatMs,
            bandwidthMbps = relayBandwidthMbps ?: nativeBandwidthMbps,
            profile = profile,
            sampleCount = 10,
        ).scoreQ

        if (nativeMetrics == null) {
            reset(initialRoute = RouteChoice.RELAY, nowMs = nowMs)
            return StartupRouteDecision(
                chosenRoute = RouteChoice.RELAY,
                nativeScoreQ = null,
                relayScoreQ = relayScore,
                reason = "Native probe unreachable -> Relay",
            )
        }

        val nativeScore = LinearCostScorer.evaluate(
            srttMs = nativeMetrics.srttMs,
            jitterMs = nativeMetrics.jitterMs,
            lossPct = nativeMetrics.lossPct,
            bufferbloatMs = nativeMetrics.bufferbloatMs,
            bandwidthMbps = nativeBandwidthMbps,
            profile = profile,
            sampleCount = 10,
        ).scoreQ

        val chooseRelay = relayScore >= nativeScore + startupRelayMarginPts
        val chosen = if (chooseRelay) RouteChoice.RELAY else RouteChoice.NATIVE
        reset(initialRoute = chosen, nowMs = nowMs)

        val reason = if (chooseRelay) {
            String.format(Locale.US, "Smart Hybrid: Relay faster (Q %.0f vs %.0f)", relayScore, nativeScore)
        } else {
            String.format(
                Locale.US,
                "Smart Hybrid: Native faster (%.0f ms vs %.0f ms Relay)",
                nativeMetrics.srttMs,
                relayMetrics.srttMs,
            )
        }
        return StartupRouteDecision(
            chosenRoute = chosen,
            nativeScoreQ = nativeScore,
            relayScoreQ = relayScore,
            reason = reason,
        )
    }

    /**
     * Patches 1 + 3 + 4: Evaluates whether live conditions warrant a TUN hot-switch
     * (`LOCAL_SHAPER <-> FULL_AEAD_RELAY`) while protecting active Game/Download sessions.
     */
    fun evaluateHotSwitch(
        nowMs: Long,
        tunnelScope: TunnelScope,
        routingMode: RoutingMode,
        failurePolicy: FailurePolicy,
        profile: TrafficProfile,
        nativeMetrics: RouteMetrics?,
        nativeRecentFailures: Int,
        relayMetrics: RouteMetrics?,
        relayReachable: Boolean,
        relayRecentFailures: Int,
        nativeBandwidthMbps: Double?,
        relayBandwidthMbps: Double? = null,
    ): HybridSwitchDecision {
        // Explicit policies never auto-switch away from their committed route
        if (tunnelScope == TunnelScope.FULL_INTERNET_TUNNEL ||
            routingMode == RoutingMode.PRIVACY_ALWAYS_TUNNEL
        ) {
            clearPending()
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = RouteChoice.RELAY,
                shouldHotSwitch = false,
                nativeScoreQ = null,
                relayScoreQ = null,
                reason = "Pinned to Relay by policy",
            )
        }
        if (tunnelScope == TunnelScope.LOCAL_SHAPER_ONLY) {
            clearPending()
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = RouteChoice.NATIVE,
                shouldHotSwitch = false,
                nativeScoreQ = null,
                relayScoreQ = null,
                reason = "Pinned to Local Shaper by policy",
            )
        }

        // Emergency blackhole rescue: if currently on RELAY and Relay is confirmed down (3+ misses),
        // fail open to NATIVE immediately unless Fail-Closed lockdown is configured.
        if (activeRoute == RouteChoice.RELAY && !relayReachable) {
            clearPending()
            if (failurePolicy != FailurePolicy.FAIL_CLOSED) {
                return HybridSwitchDecision(
                    activeRoute = activeRoute,
                    targetRoute = RouteChoice.NATIVE,
                    shouldHotSwitch = true,
                    nativeScoreQ = null,
                    relayScoreQ = 0.0,
                    reason = "Relay unreachable -> failover to Local Shaper",
                )
            }
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = RouteChoice.RELAY,
                shouldHotSwitch = false,
                nativeScoreQ = null,
                relayScoreQ = 0.0,
                reason = "Relay unreachable (Fail-Closed)",
            )
        }

        // Cannot compare or escalate to Relay if Relay has no live metrics
        if (!relayReachable || relayMetrics == null) {
            clearPending()
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = activeRoute,
                shouldHotSwitch = false,
                nativeScoreQ = null,
                relayScoreQ = null,
                reason = "Relay standby telemetry unavailable",
            )
        }

        val relayEffLoss = filterRecentLossForSwitch(relayMetrics.lossPct, relayRecentFailures)
        val relayScore = LinearCostScorer.evaluate(
            srttMs = relayMetrics.srttMs,
            jitterMs = relayMetrics.jitterMs,
            lossPct = relayEffLoss,
            bufferbloatMs = relayMetrics.bufferbloatMs,
            bandwidthMbps = relayBandwidthMbps ?: nativeBandwidthMbps,
            profile = profile,
            sampleCount = 15,
        ).scoreQ

        val nativeScore = if (nativeMetrics != null) {
            val nativeEffLoss = filterRecentLossForSwitch(nativeMetrics.lossPct, nativeRecentFailures)
            LinearCostScorer.evaluate(
                srttMs = nativeMetrics.srttMs,
                jitterMs = nativeMetrics.jitterMs,
                lossPct = nativeEffLoss,
                bufferbloatMs = nativeMetrics.bufferbloatMs,
                bandwidthMbps = nativeBandwidthMbps,
                profile = profile,
                sampleCount = 15,
            ).scoreQ
        } else {
            // Native completely unreachable while Relay is reachable -> score 0 so escalation confirms
            0.0
        }

        val currentScore = if (activeRoute == RouteChoice.NATIVE) nativeScore else relayScore
        val candidateScore = if (activeRoute == RouteChoice.NATIVE) relayScore else nativeScore
        val candidateRoute = if (activeRoute == RouteChoice.NATIVE) RouteChoice.RELAY else RouteChoice.NATIVE
        val currentRecentDrops = if (activeRoute == RouteChoice.NATIVE) nativeRecentFailures else relayRecentFailures

        // Guardrail #2: Session-safety locks (never disrupt healthy active Game or Download!)
        if (profile == TrafficProfile.GAME &&
            currentScore >= GAME_GREEN_LOCK_SCORE &&
            currentRecentDrops <= 1
        ) {
            clearPending()
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = activeRoute,
                shouldHotSwitch = false,
                nativeScoreQ = nativeScore,
                relayScoreQ = relayScore,
                reason = "Game GREEN lock active",
            )
        }
        if (profile == TrafficProfile.DOWNLOAD &&
            currentScore >= DOWNLOAD_SAFE_LOCK_SCORE &&
            currentRecentDrops <= 1
        ) {
            clearPending()
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = activeRoute,
                shouldHotSwitch = false,
                nativeScoreQ = nativeScore,
                relayScoreQ = relayScore,
                reason = "Download safety lock active",
            )
        }

        // Guardrail #3a: Cooldown between disruptive TUN switches
        if (nowMs - lastSwitchMs < switchCooldownMs) {
            clearPending()
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = activeRoute,
                shouldHotSwitch = false,
                nativeScoreQ = nativeScore,
                relayScoreQ = relayScore,
                reason = "Hot-switch cooldown",
            )
        }

        // Guardrail #3b: Asymmetric hysteresis (+10 pts to Relay, +6 pts back to Native)
        val requiredMargin = if (activeRoute == RouteChoice.NATIVE) {
            escalateToRelayMarginPts
        } else {
            returnToNativeMarginPts
        }

        if (candidateScore >= currentScore + requiredMargin) {
            if (pendingTarget == candidateRoute) {
                confirmStreak += 1
            } else {
                pendingTarget = candidateRoute
                confirmStreak = 1
            }

            if (confirmStreak >= confirmTicksRequired) {
                clearPending()
                return HybridSwitchDecision(
                    activeRoute = activeRoute,
                    targetRoute = candidateRoute,
                    shouldHotSwitch = true,
                    nativeScoreQ = nativeScore,
                    relayScoreQ = relayScore,
                    reason = String.format(
                        Locale.US,
                        "Hot-switch -> %s (Q %.0f vs %.0f)",
                        candidateRoute.label,
                        candidateScore,
                        currentScore,
                    ),
                )
            }
            return HybridSwitchDecision(
                activeRoute = activeRoute,
                targetRoute = activeRoute,
                shouldHotSwitch = false,
                nativeScoreQ = nativeScore,
                relayScoreQ = relayScore,
                reason = "Confirming ${candidateRoute.label} ($confirmStreak/$confirmTicksRequired)",
            )
        }

        clearPending()
        return HybridSwitchDecision(
            activeRoute = activeRoute,
            targetRoute = activeRoute,
            shouldHotSwitch = false,
            nativeScoreQ = nativeScore,
            relayScoreQ = relayScore,
            reason = "Holding ${activeRoute.label}",
        )
    }

    /**
     * Must be invoked ONLY after `hotSwitchTunMode()` succeeds so internal state stays
     * strictly synchronized with the real OS TUN interface.
     */
    fun confirmSwitchApplied(newRoute: RouteChoice, nowMs: Long) {
        activeRoute = newRoute
        lastSwitchMs = nowMs
        clearPending()
        switchCount += 1
    }

    private fun clearPending() {
        pendingTarget = null
        confirmStreak = 0
    }

    companion object {
        const val DEFAULT_STARTUP_RELAY_MARGIN_PTS = 5.0
        const val DEFAULT_ESCALATE_MARGIN_PTS = 10.0
        const val DEFAULT_RETURN_MARGIN_PTS = 6.0
        const val DEFAULT_SWITCH_COOLDOWN_MS = 25_000L
        const val DEFAULT_CONFIRM_TICKS = 3
        const val GAME_GREEN_LOCK_SCORE = 80.0
        const val DOWNLOAD_SAFE_LOCK_SCORE = 60.0
        private const val SINGLE_BLIP_LOSS_CAP_PCT = 4.0

        /**
         * Patch 4 recent-window loss filter:
         *   - 0 failures in recent 6 probes -> 0.0% (stale 40s-old drops cannot trigger hot-switch)
         *   - 1 isolated failure in recent 6 probes -> capped at 4.0% (below 5% critical-loss veto)
         *   - 2+ failures in recent 6 probes -> full rolling lossPct (triggers hard veto immediately)
         */
        internal fun filterRecentLossForSwitch(rawLossPct: Double, recentFailures: Int): Double =
            when {
                recentFailures <= 0 -> 0.0
                recentFailures == 1 -> minOf(rawLossPct, SINGLE_BLIP_LOSS_CAP_PCT)
                else -> rawLossPct
            }
    }
}
