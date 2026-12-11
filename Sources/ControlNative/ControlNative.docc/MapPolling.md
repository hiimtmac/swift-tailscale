# Map polling

Request the netmap as a long-lived stream, deliver each update with backpressure, and send update-only map requests.

## Overview

After registration the node sends a ``/Control/MapRequest`` to the control server's `machine/map` path. With `Stream` set, the HTTP/2 response never really ends: the server writes one framed ``/Control/MapResponse`` whenever anything changes, plus periodic keepalives. With `Stream` cleared and `OmitPeers` set, the same path accepts an *update-only* request that reports the node's endpoints and DERP preferences without returning a map.

``ControlMapPolling`` provides both as scoped operations. The lifecycle (<doc:ReconnectLifecycle>) runs them on its shared connection; the standalone ``ControlMapPolling/poll(to:configuration:machineKey:request:trustRoots:proxies:clock:timeout:onCleanupError:onUpdate:)`` and ``ControlMapPolling/update(to:configuration:machineKey:request:trustRoots:proxies:clock:timeout:onCleanupError:)`` open their own connection each time, so they can run without disturbing an active poll, at the cost of a full setup handshake per call. The lifecycle reuses its retained HTTP/2 connection for update-only requests, as Rust does. No end-to-end polling-latency measurement backs either path.

## Building requests

``ControlMapPolling/request(configuration:nodeKey:discoKey:stream:endpoints:preferredDERP:derpLatencies:)`` replaces Rust's builder chain with initializer-style arguments:

| Field | Streaming | Update-only |
| --- | --- | --- |
| `Stream`, `KeepAlive` | `true` | `false` |
| `OmitPeers` | `false` | `true` |
| `Compress` | empty: uncompressed JSON | empty |
| Endpoints, preferred DERP, latencies | Optional | Optional |

Host information carries the same hostname and application identity as registration. Both operations reject a request whose flags do not match their mode. Requests go to `machine/map` resolved against the control URL, so custom control URLs and path prefixes work.

## Delivering updates

Each poll owns one HTTP/2 stream and one reader. The reader requires a 2xx status (skipping informational responses) with no content encoding other than `identity`, then feeds DATA through the map frame decoder and applies each complete response to its netmap state (the Control catalog article `NetmapUpdates.md`). Only then does it call `onUpdate(response, snapshot)` and await it.

- Awaiting the consumer is the backpressure: there is no secondary queue and no unstructured task, and NIO keeps its normal inbound flow control.
- Returning `false` closes the stream normally.
- The snapshot is `Sendable` and copy-on-write, so consumers can pass it to actors or child tasks.
- Raw fields such as ping and browser-pop requests stay in the response for the caller; polling never acts on them.
- Corrupt JSON, a bad frame, an unsuccessful status, EOF inside a frame and an initial response without a node are distinct ``/Control/MapPollingError`` values, not a silently finished stream.

`timeout` bounds connection setup only, never the stream's lifetime. Cancellation and consumer termination close the HTTP/2 stream and its parent connection. Machine keys are borrowed, and sessions move into the codecs, as in <doc:ConnectingAndRegistering>.

## Reference behavior

Request building and streaming follow Rust `ts_control/src/client/map_stream.rs`, `map_request_builder.rs` and `node.rs` (tailscale-rs v0.7.1); merge rules follow Go (see the Control catalog article `NetmapUpdates.md`). Rust ends its unfold stream silently on several of the errors above; Swift reports them. Requested tags travel in the map request's `Hostinfo` too (CR6, described in <doc:ConnectingAndRegistering#Reference-behavior>).

## Validation

`MapPollingTests`, `MapStreamTests` and `MapPollingLifecycleTests` in `Tests/ControlTests` cover request flags, delivery order, consumer stop, stream cancellation and manually advanced setup deadlines.

`scripts/interop/interop-control-map.sh` runs three Swift identities against a disposable local Headscale with a local DERP map and no external control or relay traffic. The script header pins the Headscale version, source commit and image digest; `SWIFT_TAILSCALE_HEADSCALE_BINARY` selects a native binary built from that source instead. It writes a progress file only after the Swift consumer has observed each step:

1. The initial full map contains the existing peer and the DERP map.
2. A new peer arrives through an incremental response.
3. An update-only request changes another peer's endpoint and home DERP.
4. Reloaded DERP-region metadata reaches the snapshot.
5. Deleting the new peer removes it from the consumer's state.
6. A policy update revokes TCP port 80 and keeps 81, checked with real `MapFilter.matches` calls.

Headscale sent some deletions as full maps rather than `PeersRemoved` (with v0.27.1, `State.DeleteNode` turned a removal into a policy change that its batcher sent as a full update). Step 5 therefore checks the consumer-visible removal and accepts either form; explicit `PeersRemoved`, including removal of the last peer, is tested separately through the NIO stream reader. Do not cite the live run as proof of a Headscale `PeersRemoved` message. When the last peer was deleted the server sent no removal at all; Swift keeps Go's rule that an empty `Peers` list is not a replacement, and the lifecycle's replacement update on reconnect handles it.

The server runs with a 256 MiB, one-CPU Docker limit. The script removes credentials, private TLS keys, database state and the container afterwards; public event traces and result JSON stay under `.build/control-map-interop.*`.

```sh
# Ordinary run; set SWIFT_TAILSCALE_INTEROP_SANITIZER=address or thread to instrument
# the Swift client.
scripts/interop/interop-control-map.sh
```
