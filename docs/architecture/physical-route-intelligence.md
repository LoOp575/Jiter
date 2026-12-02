# Physical Network Route Intelligence (Rust)

## Purpose

This module adds the physical-network selection layer for Wi-Fi, cellular, and other
validated non-VPN Android networks. It complements, rather than duplicates, the existing
JITER estimators and adaptive controller.

- Existing `ewma.rs` supplies RTT, jitter, minimum RTT, and bufferbloat estimates.
- Existing `scoring.rs` supplies profile weights and non-compensatory hard vetoes.
- New `route_intelligence.rs` evaluates each physical route independently, builds a
  weighted route graph, runs Dijkstra, and applies route hysteresis/cooldown.
- Android remains responsible for discovering `Network` objects and measuring each
  network independently. The Rust module does not open sockets or alter Android routing.

## Route evaluation

A route is eligible only when it is:

1. Available.
2. Validated by Android's network capability state.
3. Not itself a VPN network.
4. Backed by fresh, valid probe metrics with at least one sample.

The existing `evaluate_linear_cost` function is reused. The route graph edge cost is
`1 - quality_score / 100`, so lower is better and the existing hard veto score caps
are respected. This avoids creating a second, conflicting set of RTT/jitter/loss weights.

## Packet loss window

`PacketLossWindow` stores a bounded rolling window of probe outcomes:

`loss_pct = lost_probe_count / total_probe_count * 100`

It measures probe-response loss, not automatically application payload loss. A production
probe implementation must distinguish timeout, cancellation, local socket failure, and
remote endpoint failure before counting a result as packet loss.

## Graph and Dijkstra

`RouteGraph` supports directed and parallel edges. Parallel edges represent competing
first-hop choices such as Wi-Fi and cellular. Dijkstra rejects negative and non-finite
edge costs and returns the lowest-cost path and first-hop route ID.

## Hysteresis and failover

`PhysicalRouteSelector` avoids route flapping:

- Initial selection chooses the lowest-cost eligible route.
- A healthy current route is retained unless a competitor improves cost by the configured
  hysteresis margin and the cooldown has elapsed.
- If the current route becomes ineligible or stale, failover to the best eligible backup
  is immediate, even during cooldown.
- If no fresh eligible route remains, the decision is `NoEligibleRoute`; callers must
  apply their explicit no-route policy rather than silently inventing a path.

Default values (0.05 normalized cost margin and 5 seconds cooldown) are starting
parameters for measurement, not proven universal optimums.

## Current integration boundary

This commit exposes a tested Rust decision module only. It does **not** yet:
- bind probe sockets to Android `Network` objects;
- connect the selector to `JiterVpnService` or the TUN forwarding path;
- change `LocalTrafficShaper`, the existing Native-vs-Relay arbiter, or Relay behavior;
- guarantee established TCP sessions survive an IP/network change.

The next integration stage is Android per-network probing using protected sockets bound
to each discovered `Network`, then passing timestamped metrics into this module. Route
application must remain a separate, explicitly tested stage.

## Tests

Run:

```bash
cd engine-rust
cargo test
```

The module tests rolling loss calculation, invalid/stale route rejection, parallel-edge
and multi-hop Dijkstra selection, hysteresis, immediate failover on route loss, and
no-route behavior.
