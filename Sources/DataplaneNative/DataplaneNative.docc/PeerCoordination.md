# Coordinating peer state

Apply control's network map to the dataplane atomically, index peers for lookup, and scope asynchronous per-peer work so stale results cannot change routing.

## Overview

Control delivers a *network map*: the local node, every peer with its keys, addresses, endpoints and home DERP region, the DERP map and the packet filter. `ControlLifecycle` already merges full maps, deltas and patches into one `NetmapSnapshot`, including an empty replacement after reconnect. ``PeerRuntime`` consumes that snapshot and owns the synchronous `DataPlane` from the `Dataplane` module inside a single actor.

Applying a map contains no `await`, so peer identities, tunnel configuration, source ownership, filter grants and routes all become visible together; no packet is processed against a partly installed map. The runtime does not repeat control's merge rules.

## Applying a network map

`apply(_:)` does the following in one actor turn:

1. Sort peers by control ID and keep the first claimant of each node key. Later peers with the same key are dropped; see <doc:PeerCoordination#Reference-behavior>.
2. Remove peers that are no longer present: their indexes, selected path, activity, discovery state, tunnel peer (sessions, session IDs and queued plaintext) and pending work.
3. Remove the tunnel peer of every peer whose node key changed, before any upsert, so keys swapped between two peers in one snapshot never collide.
4. Upsert every remaining peer. A peer whose key, Disco key, endpoints, addresses, accepted routes or home region changed first has its work invalidated.
5. Rebuild inbound routes from the local node's accepted routes, copy the filter rules into the existing `BartFilter`, and rebuild outbound routes and source ownership.

### Which routes a peer gets

A peer's AllowedIPs are split as Go's route manager splits them. Its own addresses, and any single Tailscale address such as a VIP service, are always routed. Other prefixes are subnet routes, routed only when the runtime's `PeerRoutePolicy` accepts them (`NodePreferences.acceptsSubnetRoutes`, Go's `RouteAll`). Exit routes, `0.0.0.0/0` and `::/0`, are routed only to the selected exit node (`PeerRoutePolicy.exitNodeID`, from `NodePreferences.exitNodeID`), per family, and not while control reports it offline (EX1). An expired peer contributes no routes. The same set drives outbound routes and source ownership, so a peer can originate packets only from addresses this node would send to it: only the selected exit node can source internet addresses. More specific routes keep precedence over the default route by longest-prefix match. The database keeps every advertised prefix for metadata queries; see <doc:PeerCoordination#Reference-behavior>.

A selection that resolves to no usable peer installs no default route, so internet packets are dropped rather than sent elsewhere, as Go's route manager blackholes them. `updateRoutePolicy(_:)` replaces the previous exit node's routes and ownership with the new one's in one actor turn. `observeExitRoute(_:)` publishes which default routes are installed toward the selected exit node (``ExitRouteState``); a route counts only while that peer has a relay or direct path. The public node reports a selection active only with this state for the same stable ID.

Outbound routing uses a peer's selected direct path when there is one, and otherwise its home region's DERP transport if the relay manager currently publishes one for that region. A peer with neither has no outbound overlay route, but its accepted routes still count for source ownership. The runtime does not add automatic self-loopback routes.

## Indexing peers

``PeerDatabase`` gives each stable node ID a monotonically increasing local `PeerID`. Secondary dictionaries index control IDs, node keys, Disco keys, bare hostnames and fully qualified names; BART tables index tailnet addresses and accepted routes.

- Several peers can share a route, so route lookup returns every peer at the selected prefix.
- Bare hostname collisions select the most recent insertion or rename. Removing that winner does not restore an older collision, and unrelated metadata updates do not take a hostname.
- Other indexed fields are assumed unique.
- A missing AllowedIPs list falls back to Addresses; an explicitly empty list stays empty.
- The home region comes from HomeDERP, then the legacy `127.3.3.40:<region>` DERP string, then Hostinfo's preferred region.
- An all-zero Disco key counts as absent.
- Single-family nodes are accepted, as Go accepts them. Rust requires an IPv4/IPv6 address pair.

`peers(accepting:)` returns the owners of the most-specific route that contains the queried prefix, using BART's covering prefix lookup rather than the reference prefix lookup and its compressed-leaf quirk (described in the BART catalog). `peers(routingTo:)` is an address lookup that checks the route covers the address.

### Data layout

``PeerIndex`` is a closed enum of indexed fields, where Rust uses a sealed `IndexedField` trait. Rows are `PeerNode` values: the owned `Control.Node` plus its derived hostname, accepted routes and home region. Keeping the control model avoids a second decoder; its strings and arrays are copy-on-write, so a copied row allocates only when mutated. Key indexes hash the 32 key bytes as two `UInt128` loads rather than byte by byte, without changing the shared `Keys` hashing.

The database itself is `~Copyable`: there is one authoritative mutable index set, and an accidental assignment cannot duplicate it. `upsert(_:)` borrows its argument and stores `copy new`, an explicit owned snapshot that must outlive the call. `discoKey(for:)` reads just the stored Disco key, without rebuilding the row's projection, because probe and CallMeMaybe preparation call it per peer.

## Scoping peer work

Asynchronous work that can change a peer's route, such as path discovery, must not install a result after the peer is removed or reconfigured. `withPeerWork(_:operation:)` runs the operation as a child task, together with a child that waits for invalidation. Removal, a change of the inputs listed above, or runtime shutdown ends that wait, which cancels and joins the operation.

The operation receives a ``PeerWorkToken`` holding the peer, its generation and a weak reference to the runtime. `selectUnderlay(_:for:)` installs a route only while the runtime is the token's owner and the generation is current. A weak reference, unlike a bare `ObjectIdentifier`, cannot match a later actor that reuses the address. Cancellation is cooperative: an operation that ignores it delays its scope's return, but its stale result is still rejected.

Actor isolation serializes access, but actor methods can interleave at any `await`; the generation check is what makes late results safe.

## Running the event timer

`run(unixTime:send:)` owns the dataplane timers until it is cancelled or a typed error ends it. Each iteration dispatches due events, sends their output, then races an injected-clock sleep to the next deadline against a wakeup for configuration or traffic changes. The losing child is cancelled and joined before the next deadline is read. Traffic wakes the timer only when it moves the next deadline earlier.

The `send` callback borrows each batch until its asynchronous send finishes; the caller owns the transport and its error policy. There is no hidden task, global executor or message bus. On exit the runtime stops: waiting lookups return, subscriptions end and all peers, routes and filter rules are cleared.

Lookups such as `peer(by:)` before the first complete map suspend within the caller's cancellation scope. `observeActivity(_:)` and `observePathChanges(_:)` are scoped subscriptions that keep only the latest value, like Rust's watch channel, and release their registration when the consumer returns.

`PeerRuntime<C: Clock<Duration>, Address: Hashable & Sendable & HandshakeSourceConvertible>` is generic so tests can drive a manual clock. `copyRules(to:)` accepts any `FilterStorage & ~Copyable` and mutates it in place; production passes `BartFilter`.

## Reference behavior

The runtime adapts tailscale-rs `ts_runtime::{peer_tracker, route_updater, src_filter, packetfilter, dataplane}` at tailscale-rs v0.7.1. Structured Swift tasks replace the Tokio and Kameo actor bus. Routing precedence, activity rules and hostname collision behavior match Rust. Equal-prefix route winners are unspecified in both: Rust depends on hash-map order, and Swift stores one owner per prefix.

These corrections depart from Rust:

- **P1, route queries.** Pinned BART prefix lookup returns a leaf without checking that it covers the query, so a host query could return a peer whose only route is `10.1.0.0/16` for `10.2.3.4`. Swift's `peers(routingTo:)`, which backs the public `TailscaleNode.peers(routingTo:)`, uses address lookup, which checks coverage, and `peers(accepting:)` uses BART's covering prefix lookup. BART's reference-compatible prefix lookups and their fixtures are unchanged.
- **P2, duplicate node keys.** Rust panics, and Swift's tunnel previously tripped its key-collision precondition, when two peers share a node key or swap keys in one snapshot. Swift keeps the first claimant in control-ID order, releases changed keys before upserting, and the database keeps the new owner's key index entry. Go remains the wire authority; control input must not crash the node.

- **RT1, route eligibility.** Rust installs every AllowedIPs prefix as an outbound route and a source owner. A peer advertising an approved exit node then silently received all traffic to public addresses, and could inject packets from any public source address. (Longest-prefix matching kept other peers' own addresses safe.) Swift follows Go v1.104.7 `net/routemanager` (`peerViewOf`, `eligible`): exit routes go to, and are accepted from, the selected exit node only; subnet routes need `RouteAll`, defaulting as Go's `DefaultRouteAll` does (on for iOS, tvOS, watchOS, visionOS, Android and Windows; off elsewhere; the browser client never accepts them); expired peers contribute nothing. Swift keeps Rust's fallback from an absent AllowedIPs list to Addresses, where Go routes nothing. `PeerRoutesTests` ports Go's `TestUpsertPeerNodeView`, VIP-service, `TestExitNodeGating` and expired-peer cases; `PeerRuntimeTests` checks source ownership under both policies, and `PeerRuntimeExitTests` ports `TestExitNodeBlackhole` with routes and source ownership checked together for selection, switching, removal, withdrawal, single-family exits and subnet precedence.
- **EX1, offline exit nodes.** Go keeps routing to a selected exit node that control reports offline. Swift fails closed: its default routes are withdrawn until control reports it online again. Unknown presence counts as online.

## Validation

- `PeerDatabaseTests` ports the five original Rust peer database tests (`test_indices`, `test_names` and the three property tests). `PeerDatabaseReferenceTests` replays the 7,296-operation transcript generated from the historical `b44db0da` reference (`build-reference.py peer --historical`); `peer_db.rs` is unchanged at v0.7.1 and removed at `850e4b7`, which keeps peers in the Rust KV store, so these ports and the transcript remain as historical-reference coverage; regenerate or check it with `python3 scripts/references/fixtures.py write peer` (or `check peer`).
- `PeerRuntimeTests`, `PeerRuntimeTaskTests` and `PeerRuntimeIntegrationTests` cover the 45-second expiry boundary, retries, cancellation, stale generations, expired owners, subscriber cleanup, clock failure, and duplicate and swapped keys, all with a manual clock.
- `scripts/benchmarks/bench.py run peer NEW_SNAPSHOT` measures `peer.lookup128`, `peer.replace128`, `peer.discoKey128` and the dataplane kernels against matched Rust; add `--all dataplane-all` for the full regression guard.
