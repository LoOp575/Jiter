# Network Route Intelligence: Stage 1

## Scope

Stage 1 adds observation-only multi-network discovery. It does not change the active
default route, TUN packet forwarding, LocalTrafficShaper, HybridRouteArbiter, or Relay.

## Data model

Each Android physical network is represented by:

- Android network handle
- Transport: Wi-Fi, Cellular, Ethernet, or Other
- INTERNET capability
- VALIDATED state
- NOT_VPN guard
- Metered and roaming flags
- Interface name
- Advertised downstream/upstream link capacity

A network with INTERNET but without VALIDATED is retained as a potential route so
the next stage can probe it. Only INTERNET + VALIDATED + non-VPN networks are
eligible for route selection.

## Android discovery

NetworkDiscovery registers a NetworkCallback using a NetworkRequest that requires
INTERNET and NOT_VPN and accepts Wi-Fi, Cellular, and Ethernet transports. It
also seeds its inventory from ConnectivityManager.allNetworks to cover networks
already present during startup.

The callback updates an in-memory NetworkInventory on available, capability,
link-property, and lost events. It exposes the Android Network object by handle
for a later stage to bind probe and upstream sockets with Network.bindSocket().

## Safety boundaries

- No call to set underlying networks on VpnService.
- No call to Network.bindSocket() yet.
- No TUN route changes.
- No changes to Relay or LocalTrafficShaper.
- VPN transports are excluded to avoid treating Jiter's own TUN as a physical uplink.
- Inventory is observation-only and is not yet connected to production routing.

## Tests

JVM unit tests cover dual-network inventory, validation gating, no-internet networks,
VPN exclusion, network-loss removal, and metadata refresh for an existing handle.

## Next stage

Stage 2 adds per-network active probes bound to the discovered Network objects,
with independent RTT/loss samples and bounded probe cadence.
