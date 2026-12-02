# Physical Route Intelligence: Kotlin → JNI → Rust

## Current scope

The Android service starts physical network discovery and per-network TCP-connect probes while Jiter is GO. The probe socket is protected from the VPN and bound to the specific Android `Network`. Probe snapshots are passed to the Rust physical-route selector through the existing C++ JNI library and the versioned C ABI.

This stage computes and stores a route decision only. It does **not** change the Android default network, bind application sockets, alter TUN routing, or switch between Local Shaper and Relay.

## Measurement contract

| Metric | Source | Selector treatment |
|---|---|---|
| SRTT | Smoothed TCP connect RTT | Measured and scored |
| Jitter | RFC 6298-style RTT variation estimate | Measured and scored |
| Probe failure % | Rolling TCP connect probe outcomes | Reliability/reachability signal only |
| Packet loss % | Not currently measured by this probe | Unknown, not zero |
| Bufferbloat | No per-network loaded-vs-idle test yet | Unknown, not zero |
| Active throughput | No active throughput test yet | Unknown, not zero |
| Android link bandwidth | OS capability hint | Not currently passed as active throughput |

Probe failure percentage is not packet loss. A failed TCP connection can be caused by DNS, filtering, server availability, routing policy, or timeout. The selector uses it as a reliability signal and never applies packet-loss hard vetoes unless a real packet-loss measurement is supplied.

## Rust scoring

The selector reuses the established traffic-profile weights, but normalizes over metrics available for that route. Missing bufferbloat and bandwidth metrics do not receive fabricated zero values. Confidence is reduced while measurements are incomplete. Existing hysteresis and cooldown remain in force.

## C ABI

- `jiter_route_selector_create/destroy/reset`
- `jiter_route_selector_select`
- ABI version: `JITER_ROUTE_SELECTOR_ABI_VERSION = 1`
- Maximum candidate count per call: 32
- Candidate fields explicitly distinguish probe failure, packet loss, bufferbloat, and bandwidth availability.
- FFI functions guard Rust panics and validate pointer/count arguments.

## JNI/Kotlin

`NativeEngineBridge` exposes the selector JNI calls. `PhysicalRouteSelectorBridge` converts Android network candidates and probe snapshots into primitive arrays, calls Rust, and returns a typed decision. The VPN service evaluates the candidate set after each probe cycle while GO is active and clears the selector on STOP.

## Safety boundary and next validation

1. Verify Rust unit/FFI tests.
2. Verify Kotlin unit compilation and Android NDK C++/JNI compilation.
3. Build Debug and Release APKs and confirm `libjiter_native.so` is bundled.
4. Test with Wi-Fi and cellular simultaneously on a physical Android device.
5. Compare selector output against independently observed route RTT before any route-application work.

No physical route switching is enabled in this stage.


## Guarded physical socket binding

The Rust selector is called from the GO probe loop through Kotlin -> JNI/C++ -> Rust.
For Local Traffic Shaper mode, newly-created outbound TCP and UDP sockets are bound through
Android's `Network.bindSocket` to the selected validated physical network after
`VpnService.protect()`. If selection is absent, stale, or binding fails, Android's default
network behavior is retained. Relay sockets are unchanged.

UDP flows are recreated on the next packet when the selected route ID changes. Existing TCP
flows are not migrated: changing network/IP can invalidate their connection state, so they
may reset and applications must reconnect. This is not seamless migration of every session.

Real-device validation is still required with Wi-Fi and cellular concurrently available:
verify socket egress per interface, UDP recovery after route change, TCP reconnect behavior,
and fallback when the selected network disappears.
