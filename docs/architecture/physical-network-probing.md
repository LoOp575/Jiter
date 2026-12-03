# Android physical network probing and route application

## Scope

`PhysicalNetworkProbe` measures each discovered Android `Network` independently.
It protects its TCP probe socket from the VPN, resolves DNS through the supplied
network, and binds the probe socket to that exact network before connecting.

While GO is active, `JiterVpnService` feeds fresh measurements and the latest live
network inventory into the Rust `PhysicalRouteSelector`. The selector applies the
profile-weighted route cost, health eligibility, hysteresis and cooldown. Its selected
network handle is then passed to `LocalTrafficShaper` for newly-created outbound
TCP and UDP sockets.

The Rust selector itself remains a decision engine. Android's `Network.bindSocket`
is the platform mechanism that applies the decision to a socket. Relay routing and
the Relay/VPS implementation are not modified by this local physical-route path.

## Metrics

- TCP connect RTT, smoothed with RFC 6298-style SRTT / RTTVAR.
- Rolling TCP probe failure percentage over the last 25 attempts.
- Attempt count, successful sample count, last attempt time and outcome.

**Important:** TCP connection failures are not a precise packet-loss measurement.
They can result from filtering, server load, DNS failure, routing policy or timeout.
The exported field is deliberately named `probeFailurePct`, not `packetLossPct`.
A later UDP echo endpoint or instrumented endpoint is required for true probe packet loss.
Bufferbloat and active throughput are not claimed as measured by this probe.

## Route application and fallback

- The selector is evaluated against a refreshed inventory after probes complete.
  A network that disappeared during a blocking probe is excluded from that decision.
- The selected route ID is captured once per new flow and passed with the socket to
  the binding callback, preventing a selection/bind race.
- Socket order is `VpnService.protect()`, then `Network.bindSocket()`, then connect.
- If the selected network disappeared before binding, the socket remains on Android's
  default underlying network.
- If an attempted physical bind fails, the possibly affected socket is closed and a
  fresh VPN-protected socket is created for default-network fallback.
- UDP flows are closed and recreated on the next packet after the selected route ID changes.
- Established TCP sessions are not transparently migrated. New TCP flows use the current
  selected route; an old TCP session may need the application to reconnect.
- The code does not promise a seamless handover or lower remote-server/ISP latency.

## Tests and remaining device validation

JVM tests cover RTT smoothing, rolling failure window, missing RTT on failed probes,
and route/sample metadata. CI also builds the Android Debug and R8 Release APKs.

Real Android device tests are still required to verify:
1. Wi-Fi and cellular are simultaneously available and independently probed.
2. New sockets actually egress through the selected interface.
3. UDP flow recreation and fallback after the selected network is lost.
4. TCP behavior when its original physical network disappears.
5. STOP/GO cleanup, VPN protection and absence of VPN routing loops.
