# Overlay and underlay routing

Choose where each packet goes next: a WireGuard peer, a local overlay recipient or nowhere, and then the transport and endpoint that carry each peer's encrypted batch.

## Overview

A Tailscale node routes packets on two networks. The *overlay* is the logical IP network that applications see; its routes say which peer owns an address or subnet. The *underlay* is the real network that carries encrypted WireGuard datagrams, directly over UDP or through a DERP relay. Routing happens once on each side:

| Router | Input | Decision |
| --- | --- | --- |
| ``OutboundOverlayRouter`` | Cleartext packets from local applications | Longest-prefix match on the destination address: a WireGuard peer, loopback to a local overlay transport, or drop |
| ``InboundOverlayRouter`` | Decrypted packets from peers | Longest-prefix match on the destination address: a local overlay transport, or drop |
| ``OutboundUnderlayRouter`` | Encrypted batches, one per peer | The peer's currently selected transport and endpoint, or drop |

An address with no route is dropped. Routing only decides; it does not send packets, discover paths, authenticate, apply the packet filter or register the node. ``DataPlane`` runs these routers around the tunnel and filter (see <doc:PacketProcessing>).

## Overlay routes

Both overlay routers keep a BART `Table` of actions keyed by prefix, so `10.1.0.0/16` and a more specific `10.1.2.0/24` can name different actions and the longer prefix wins. An explicit `.drop` action lets a more specific prefix carve a hole in a broader route. ``OutboundOverlayRouter/replaceRoutes(_:)`` and ``InboundOverlayRouter/replaceRoutes(_:)`` take ownership of a complete new table and return the old one, so a configuration change is one exchange rather than a sequence of edits visible to packets.

### Finding the destination

The routers read the destination address exactly as tailscale-rs `ts_packet::PacketMut::get_dst_addr` does:

| First nibble | Minimum length | Destination bytes |
| --- | --- | --- |
| 4 | 20 | 16–19 |
| 6 | 40 | 24–39 |
| Anything else | — | None; the packet is dropped |

Nothing else is checked: not the IPv4 header length or options, checksums or declared lengths. Using the stricter `IPv4HeaderView` here would drop packets that the reference routes; header validation belongs to inspection after decryption (``PacketInspection``). The bytes are read with bounds-checked `RawSpan` loads into a small owned `IPAddress`, so no view of the packet outlives the read, and the packet can then be moved into its output batch.

### One lookup per destination per call

A batch often holds many packets to the same address. Each `route(_:)` call keeps a dictionary from destination address to the decided action, so each distinct address walks the BART tree once. A batch of one packet skips the dictionary. The cache lives only for that call, so replacing the table never needs invalidation. The key hashes the address family and every address byte, so IPv4 and IPv6 addresses with equal leading bytes stay distinct.

## Underlay routes

``OutboundUnderlayRouter`` maps each `Transport.PeerID` to an `UnderlayDestination`: a transport identifier plus an endpoint. Peers without a mapping are dropped. Batches for peers that share a destination are combined into one output batch. A mapped peer's batch is forwarded even when it is empty, as in Rust.

The router is generic over `Endpoint: Hashable`, and destinations compare with the endpoint's own equality. Callers choose the representation: the native runtime uses ``DiscoAddress``, and tests use small values. The router imposes no fixed list of address kinds and no boxed endpoint.

## Batches and ownership

Packets are `Tunnel.Packet` values: noncopyable owners of their bytes. A router consumes its input `UniqueArray<Packet>`, moves each packet out with `Packet.take(from:)` and appends it to the batch for its destination. Payload bytes are never copied.

``PacketBatches`` groups packets by destination. The standard `Dictionary` cannot store noncopyable values, so it keeps a dictionary from destination to position plus a `UniqueArray` of ``PacketBatch`` values that own the packets. With a single destination it uses no dictionary at all; the index is created when a second destination arrives. When the underlay router combines batches, the first batch for a destination keeps its whole packet buffer and later batches move their packets into it through an `OutputSpan`.

``PacketBatches/batches`` lends a `Span` for inspection without taking ownership; ``PacketBatches/takeBatches()`` consumes the collection and hands the owned batches to the next stage.

Within one destination, packets keep their input order, for inbound delivery and for every outbound destination. Batches also appear in the order their destinations first occur. Rust walks a hash map here and promises no order between destinations, so treat that second property as an implementation detail, not a compatibility promise.

### Why not a noncopyable dictionary

Swift Collections 1.7.2 has a preview `UniqueDictionary<Key, Value: ~Copyable>` that could own the batches directly. It requires the disabled `UnstableHashedContainers` trait and is outside the package's source-stable API, so it is not used. The current layout gives contiguous iteration, stable positions while grouping and an output array that transfers without rebuilding. It costs a second collection, a duplicate copy of each destination and an indexed access after each lookup. The two layouts have not been benchmarked against each other.

## Reference behavior

The routers port tailscale-rs v0.7.1, `crates/net/ts_dataplane/src/overlay_router/{inbound,outbound}.rs` and `underlay_router/outbound.rs`, keeping their BSD-3-Clause provenance. Routing decisions, drops, empty mapped batches and destination extraction match Rust; there is no behavior difference and no difference identifier. The internal structure differs:

| Rust | Swift | Reason |
| --- | --- | --- |
| Consumes `Vec<PacketMut>`, groups packets into a hash map of vectors by destination, then looks up each distinct address | Looks up each packet in turn with a per-call decision cache | No intermediate packet groups; payloads move straight into their output batch |
| Hash maps of packet vectors | ``PacketBatches``: position dictionary plus `UniqueArray<PacketBatch>` | `Dictionary` cannot hold noncopyable batches |
| Open, dynamically typed endpoint in a small inline box | Generic `Endpoint: Hashable` | Caller-defined endpoints without boxing |

## Validation

The three upstream router tests are ported with their module paths, addresses, payloads, transport IDs and expected outputs: `OverlayRouterTests` (`outbound::tests::test_outbound_overlay`, `inbound::tests::test_inbound_overlay`) and `UnderlayRouterTests` (`test_outbound_underlay`). `RouterBehaviorTests` adds IPv6 and default routes, more-specific drops, table replacement, malformed and empty input, packet order and payload preservation, distinct IPv4 and IPv6 cache keys, underlay grouping by transport and endpoint with empty mapped batches and route removal, and destination extraction for every first byte at lengths 0 through 64. `PacketBatchesTests` covers promotion from one destination to several.

`RouterReferenceTests` replays 2,304 destination-extraction vectors (every first byte at nine lengths) recorded from the pinned Rust reader in `Tests/DataplaneTests/Fixtures/RouterDestinationFixtures.swift`. Check or regenerate them in the bounded validation scope; the script builds the separate Rust reference at the historical `b44db0da` pin (the destination reader is unchanged at v0.7.1), which SwiftPM never links:

```sh
python3 scripts/references/fixtures.py check routing
```

Routing benchmarks compare matched Swift and Rust workloads:

```sh
scripts/benchmarks/bench.py run routing NEW_SNAPSHOT
scripts/benchmarks/bench.py run routing NEW_SNAPSHOT --all --guard COMPARISON_BASELINE
```

The first form runs the routing workloads plus the `placeholder.integerSum` control; `--all` captures the complete Swift suite and compares it with the named baseline. The shared `local-main` guard always runs.

## Topics

### Routers

- ``OutboundOverlayRouter``
- ``InboundOverlayRouter``
- ``OutboundUnderlayRouter``

### Batches

- ``PacketBatches``
- ``PacketBatch``
