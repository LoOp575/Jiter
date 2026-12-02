# Android per-network probe stage

## Scope

`PhysicalNetworkProbe` measures each discovered Android `Network` independently.
It protects its TCP socket from the VPN and binds the socket to the supplied physical
network before connecting. DNS lookup is also performed through that same Network.

The probe is observation-only. It does not change `JiterVpnService`, TUN forwarding,
`LocalTrafficShaper`, Native-vs-Relay arbitration, or Android's default network.

## Metrics

- TCP connect RTT, smoothed with RFC 6298-style SRTT / RTTVAR.
- Rolling TCP probe failure percentage over the last 25 attempts.
- Attempt count, successful sample count, last attempt time and outcome.

**Important:** TCP connection failures are not a precise packet-loss measurement.
They can result from filtering, server load, DNS failure, routing policy or timeout.
The exported field is deliberately named `probeFailurePct`, not `packetLossPct`.
A later UDP echo endpoint or instrumented endpoint is required for true probe packet loss.

## Safety

- `protectSocket` is mandatory at the call site; a rejected socket is counted as a failed probe.
- DNS uses `Network.getAllByName` for the selected network.
- `Network.bindSocket` pins the socket to the selected physical network.
- Every socket is closed after one bounded connect attempt.
- The class never changes the VPN's underlying networks or TUN route.

## Tests

JVM tests cover RTT smoothing, rolling failure window, missing RTT on failed probes,
and route/sample metadata. Android device tests are still required to validate actual
Wi-Fi + cellular probing and VPN socket protection.
