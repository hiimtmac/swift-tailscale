# Map frames and netmap state

Split the map stream into messages and merge each response into one coherent netmap snapshot, following Go's update rules.

## Overview

After registering, a node keeps one long-lived HTTP/2 request open, and the control server streams ``MapResponse`` messages down it. The first describes the whole network: the local node, its peers, the DERP relay map and the packet filter. Later messages are usually *deltas*: a peer added, an endpoint changed, a filter replaced. The client must apply each delta to its current state in exactly the way Go's `controlclient` does, or the two sides disagree about the network.

This module provides the two synchronous pieces: ``MapFrameDecoder`` finds message boundaries, and ``NetmapState`` merges responses into a ``NetmapSnapshot``. The HTTP/2 stream, consumer callbacks and reconnection live in `ControlNative`.

## Framing

Each message on the stream is a four-byte **little-endian** unsigned length followed by that many bytes of uncompressed JSON. HTTP/2 DATA frames do not line up with messages: one frame may hold several messages or part of one.

``MapFrameDecoder/next(from:onFailure:)`` consumes from an `inout ByteBuffer` and returns a decoded response once a message is complete, or `nil` when it needs more bytes. It keeps only the incomplete message, grows its storage with bytes that actually arrive rather than allocating the advertised length up front, and releases the storage after each message so one large response does not pin its capacity. A length of zero or above 256 MiB is ``MapPollingError/invalidResponse`` before any body is buffered. ``MapFrameDecoder/finish()`` reports ``MapPollingError/truncatedResponse`` if the stream ends inside a message.

## Merge rules

``NetmapState/apply(_:now:)`` mutates the snapshot synchronously and in wire order:

| Input | Result |
| --- | --- |
| First non-keepalive response without `Node` | ``MapPollingError/missingInitialNode``; nothing is changed |
| `KeepAlive` | Peers, filter, DERP map and domain unchanged. A supplied dial plan is kept |
| `Domain` | Keeps the latest nonempty value for the map session. A new session starts without a domain |
| Non-empty `Peers` | Replaces the peer set; peer deltas in the same response are ignored |
| Empty or absent `Peers` | Applies deltas in order: `PeersRemoved`, `PeersChanged`, `PeerSeenChange`, `OnlineChange`, then `PeersChangedPatch`. An empty list is not a deletion |
| `PeerSeenChange` | `true` sets last-seen to the reader's current time; `false` clears it |
| Patch field missing | Keeps the old value. Zero DERP region or capability version means unchanged; an explicit empty endpoint list clears endpoints. Unknown node IDs are ignored |
| `DERPMap` with missing or `null` regions or home-scores | Keeps the previous ones; an explicit empty map clears them |
| `PacketFilter` | Replaces the unnamed rule set |
| `PacketFilters` | Absent keeps the named sets; an entry with an empty list or `null` removes that name; `"*": null` clears all. A non-null `"*"` entry is reserved by Go and ignored |

Filter rules are converted to executable rules on the way in; application-only grants contribute none. The filter state itself is described in the PacketFilter catalog article *Filter evaluation and state* (`PacketFilterEvaluation.md`). `DerpMap` and `DerpHomeParams` track whether their collections were present on the wire, and setting them in code marks them explicit, so "omitted" and "empty" survive both decoding and re-encoding.

The `now` argument is wall-clock text used only for last-seen estimates, not a timer; the stream reader's time source is injectable for tests.

## Snapshots

``NetmapSnapshot`` holds the local node, a peer dictionary keyed by node ID, the DERP map, the packet filter, the dial plan and the control domain. The control domain is a tailnet label. MagicDNS derives its suffix from the local node name. The snapshot's collections and filter are copy-on-write, so a consumer can keep a snapshot, or send it to an actor, and it will not change when the next response arrives; nothing is copied eagerly. Snapshots intentionally outlive the receive buffer, so no borrowed view type is needed here.

## Reference behavior

Rust `ts_control::client::map_stream` and `ts_runtime::peer_tracker` (tailscale-rs v0.7.1) convert borrowed serde records to owned updates and publish shared `Arc<StateUpdate>` values to separate peer and filter actors. Swift applies each response in the single stream reader instead. Go `control/controlclient/map.go` supplies the merge rules (tailscale v1.90.0, with the domain rule verified against v1.104.7).

| ID | Input | Rust | Go and Swift |
| --- | --- | --- | --- |
| CP1 | `"Peers": []` | Replaces all peers with none | Not a replacement; deltas apply |
| CP2 | Seen or online change and a patch for the same node | The patch replaces the status update | Each field is updated independently |
| CT1 | Frame length above 256 MiB | No limit (Rust and Go v1.90) | Rejected before buffering, as Go v1.104.2's `maxCompressedMapResponseSize` |

CP1 means a server that removes the last peer by sending an empty `Peers` list leaves that peer in place until the next full map or reconnect; each new connection starts from empty state (see the lifecycle in `ControlNative`).

## Validation

`Tests/ControlTests/MapDERPTests.swift` ports all five cases of Go's `TestDeltaDERPMap` under their original names. `MapPollingTests` and `MapStreamTests` cover framing at every split, coalesced messages, truncated EOF, the initial-node rule, every patch field, filter updates, domain retention and retained snapshots. The live Headscale map test is described with the lifecycle in `ControlNative`.
