# Peers, addresses and updates

Look up this node's addresses and its peers' metadata, and follow changes with latest-value async sequences.

## Overview

Control sends the node a *network map*: this node's own record, its peers, their tailnet addresses, keys and accepted routes. The node's queries answer questions about that map. They wait for the first complete map, so authorization alone does not make them return.

```swift
let me = try await node.selfNode()
let address = try await node.ipv4Address()
if let database = try await node.peer(named: "database.example.ts.net") {
    print(database.status)
}
for try await peers in await node.peerUpdates() {
    print(peers.map(\.hostname))
}
```

## Query the map

| Operation | Answer |
| --- | --- |
| `selfNode()` | This node's `NodeInfo` |
| `currentTailnet()` | Control's name for the tailnet, the MagicDNS suffix and whether MagicDNS is on |
| `ipv4Address()`, `ipv6Address()` | This node's tailnet address in that family; `unaddressable` if the tailnet assigned none |
| `peer(named:)` | The peer with exactly this name, or `nil` |
| `peer(tailnetIP:)` | The peer that owns this tailnet address, or `nil` |
| `peers(routingTo:)` | Every peer that accepts the most specific route covering the address, ordered by ID |
| `whoIs(_:)` | The device, owner and granted capabilities behind a tailnet address; see below |
| `certificateDomains()` | The names control lets this node get HTTPS certificates for |

Name lookup is exact and case-sensitive, and ignores trailing dots. Tailnet-IP lookup does not match addresses that are only reachable through a peer's routed subnet; use `peers(routingTo:)` for those. These are metadata lookups: they do not perform DNS resolution, see <doc:ResolvingNames>, and a route answer does not prove that the peer forwards that subnet.

## Identify who connected

`whoIs(_:)` answers Go's `WhoIs`: given the remote address of an accepted connection, it returns a `PeerIdentity` with the peer's `NodeInfo`, its owner as a `UserInfo`, and the application capabilities the tailnet policy grants it toward this node.

```swift
try await listener.withConnection { stream in
    guard let caller = try await node.whoIs(stream.remoteEndpoint) else { return }
    print("Hello, \(caller.user.loginName)")
}
```

The answer comes from the authenticated network map, never from anything the caller sends. A packet from a tailnet address can only come from the peer that owns it, so the answer identifies the connection. It is current only as of the latest map: look the identity up for each connection or request rather than caching it. IPv4-mapped IPv6 addresses match their IPv4 owner. `whoIs` returns `nil` for an address no node owns (including addresses reached through a subnet route) and, as in Go, when control has not sent the owner's profile. This node's own addresses identify this node; `selfNode().user` is the account the node is signed in as. Devices owned by tags report control's shared tagged-devices profile.

`capabilities` holds grants from the tailnet policy's `grants` section (Go's `CapMap`): each capability name maps to its values as raw JSON text. Grants are matched by the peer's address toward this node's address of the same family, joined in policy order. They are information for your own authorization decisions; the packet filter enforces network access separately. For a peer that control marks as not covered by tailnet lock (`UnsignedPeerAPIOnly`), only `tailscale.com/cap/ingress` is reported. That mark comes from the control server itself, and this library does not verify tailnet lock signatures, so it is no protection against a compromised control server (the package README's *Security limitations* section). The `TailscaleNIO` product adds an overload that takes a channel's `SocketAddress`, such as Hummingbird's `context.remoteAddress` or Vapor's `request.remoteAddress`, and `TailscaleGRPC` one that takes a `ServerContext`.

## Ping and measure the network

`ping(_:timeout:)` sends a Disco ping, as `tailscale ping` does by default: one through the peer's DERP home region and one over UDP, to the selected direct path or else every endpoint the peer advertises. The first reply wins, and the `PingResult` reports `.direct(endpoint)` or `.relay(region:)` with the round trip time. A first ping often answers through DERP while NAT traversal is still in progress. A Disco ping checks reachability and path choice; it does not pass through the peer's packet filter. It throws `nameNotFound` when no peer owns the address and `timedOut` when nothing answers.

`networkReport()` returns the node's latest measurement, like `tailscale netcheck`: DERP region latencies, fastest first, the home region peers use to reach this node by relay, the public UDP address a STUN server last saw, and whether an IPv6 UDP socket is available. It waits for the first measurement after the network map arrives. The node measures again when the relay map or host network changes, not on every call.

`currentPath(to:)` reports the path the node sends a peer's packets on right now, as `tailscale status` does with `CurAddr` and `Relay`: `.direct(endpoint)` while path discovery has a trusted direct UDP path, otherwise `.relay(region:)` for the peer's home DERP region, or `nil` while the node has neither, for example before its relay connection is up. It sends nothing; use it for a live direct/relay indicator and `ping` to test the path. It throws `nameNotFound` for a node that is not a current peer, including this node. The path can change at any moment, so query it again when it is needed.

`statistics()` returns counters of traffic the node discarded, totalled over its lifetime, including runtimes replaced after a logout or key regeneration. `droppedInboundPackets` counts packets from peers that the userspace network stack dropped because 1,024 were already waiting for it (N10); packets the packet filter rejects are not counted. The call never waits for a network map and keeps the final totals after the node stops.

## Tailnet metadata

`currentTailnet()` returns a `TailnetInfo`, Go's `ipnstate.TailnetStatus`. `name` is the label control gives the tailnet, such as `example.com` or `user@example.com`, kept for the map session when later responses omit it. `magicDNSSuffix` is the suffix of this node's own name, which every peer's MagicDNS name shares; it is the same value as `selfNode().tailnet`. The two can differ, so show `name` to people and use the suffix to recognize tailnet host names. `magicDNSEnabled` reports control's `Proxied` DNS setting. An account label combines this with `selfNode().user`, whose `loginName` and `displayName` identify who signed in; tagged nodes have no user profile. `peerUpdates()` yields after each network map, including one that changes only this node or the tailnet, so read the tailnet again then.

## Peer metadata

`NodeInfo` is an immutable snapshot: IDs, hostname and tailnet, capability version and capabilities, tags, IPv4 and IPv6 tailnet addresses, purpose-prefixed public keys, key expiry, accepted routes, underlay addresses, home DERP region, control-plane presence and the owning user. Accepted routes list everything the peer advertises, including routes this node does not use; see `NodeConfiguration.acceptsSubnetRoutes`. Timestamps keep control's exact RFC 3339 text and its precision. A retained snapshot does not change when control renames or removes the peer; query again for current data.

`NodeStatus` is control's presence report: `.online`, `.offline(lastSeen:observedAt:)` or `.unknown`. `lastSeen` is control's timestamp, which may be absent or rounded; `observedAt` is this node's Unix time when the report arrived, and the two clocks may differ. Presence is not reachability.

Incremental map updates change presence only for the peers they mention. An update that reports only "online" does not reuse an old last-seen time, and a patch with unknown status keeps the last known presence. A full peer list replaces all presence.

## Follow updates

`peerUpdates()` and `stateUpdates()` return `NodeUpdates`, an `AsyncSequence` whose failure type is `NodeError`.

- Each iterator tracks its own position. A slow reader receives the latest value and may skip intermediate ones.
- An iterator's first value is the current one, at once. For `peerUpdates()` that is `[]` until the first map arrives, and again after `logout()`.
- Only a suspended `next()` registers with the node. Dropping an iterator between calls needs no cleanup, and cancelling `next()` removes only that waiter.
- A peer sequence finishes at shutdown, or throws the node's terminal failure. A state sequence delivers the final stopped state, including its failure, and then finishes.

## Reference behavior

`whoIs`, `ping`, `networkReport` and `certificateDomains` have no tailscale-rs counterpart; they follow Go v1.104.5 (`LocalBackend.WhoIs` and `nodeBackend.peerCapsLocked`, magicsock `endpoint.discoPing`, the netcheck report fields this node measures, and `tsnet.Server.CertDomains`). `currentTailnet` and `currentPath` have no tailscale-rs counterpart either. They are the fields of Go's LocalAPI `/status` that applications read, checked against Go v1.104.6/v1.104.7: `LocalBackend.populateStatus` sets `CurrentTailnet` from `NetworkMap.Domain`, `MagicDNSSuffix()` and `DNS.Proxied`. magicsock `endpoint.populatePeerStatus` sets `CurAddr` only while it sends to a UDP address alone, which is Swift's trusted selected path. When this node's name has no dot, Go reports the whole name as the suffix; Swift reports `nil`, as `NodeInfo.tailnet` does. `PeerCapabilityGrantsTests` ports Go's `TestPeerCaps`.

The queries follow the Rust `tailscale` crate's `self_node`, `ipv4_addr`, `ipv6_addr`, `peer_by_name`, `peer_by_tailnet_ip` and `peers_with_route`, including their waits for the first map, reviewed at tailscale-rs v0.7.1 (`src/lib.rs` is unchanged since the `0d41a6ff` review). Presence projection follows `ts_control::NodeStatus::new` and the pinned Rust map stream's precedence for peer-seen, online and patch updates.

Difference **P1**: in tailscale-rs v0.6.1 through v0.7.1 (`ts_bart` unchanged), BART prefix lookup can return a leaf without checking that it covers the query, so a host query could return a peer whose only route is `10.1.0.0/16` for `10.2.3.4`. `peers(routingTo:)` instead uses address longest-prefix lookup, and the node's internal prefix query uses a covering prefix lookup; both check coverage. BART's own reference fixtures are unchanged. See <doc:BART> for the route table.

## See Also

- <doc:ResolvingNames>
- <doc:NodeShutdown>
