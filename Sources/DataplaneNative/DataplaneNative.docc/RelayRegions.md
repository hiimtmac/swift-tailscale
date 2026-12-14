# Managing DERP region connections

Keep the home relay connected, open other regions on demand, recover failed connections within a fixed budget, and withdraw removed regions cleanly.

## Overview

DERP relays forward encrypted packets between nodes that cannot reach each other directly. Relay servers are grouped into *regions*. A node stays connected to its *home region* so peers can always reach it, and connects to another region only while it is sending to or receiving from a peer homed there. Learning a peer's region does not open a socket.

``MultiDERP`` is the relay manager. It is an actor; one caller-owned `run(home:connect:onTransports:onPacket:onFailure:)` task group owns every region worker, the home-selection subscription and transport publication. Framing, authentication and the Go wire policy belong to the `DERP` and `DERPNative` targets; this article covers connection lifecycle.

## Regions and transports

Every region in the DERP map is given a stable `UnderlayTransportID` as soon as it appears, before any connection exists. `PeerRuntime` can therefore route to a dormant region, and the first packet sent there wakes it. The ID survives ordinary retries and configuration changes; it changes only when a region is removed and re-added or replaced after exhausting its retries.

`transports` lists every region except failed ones. Changes are published to `onTransports` 25 milliseconds after the first change; later changes within that window are coalesced into the same publication and do not extend it.

Each region has a phase, `DERPRegionPhase`: dormant, connecting, connected or failed.

## When a region is connected

A dormant region connects when it is the home region, when its send queue holds a batch, or when a failed connection needs a retry.

- Sending or receiving a peer packet records activity. DERP control frames such as keepalives do not.
- A non-home connection closes after ten seconds without activity and returns to dormant. The home connection never idles out, but any connection that receives nothing at all, keepalives included, for 120 seconds fails and reconnects (D15).
- A host network change that removes a connection's local address restarts that connection without spending its retry budget (D15).
- Changing the home region recomputes the idle deadline from the last activity; it does not reset it.
- ``DERPHomeSelection`` supplies the home region from latency measurements. An empty measurement keeps the previous home.

The idle monitor rechecks the latest activity timestamp when its sleep ends, so traffic extends the deadline without recreating a timer per packet. Home and configuration changes wake it immediately.

## Applying DERP map updates

`apply(_:)` uses an update only when it replaces the previous state or carries a DERP map; other updates leave the regions intact. It then applies the snapshot's merged DERP map, and a snapshot without one removes every region.

- An unchanged region keeps its connection, including across a control reconnect. Equality compares each server's hostname, addresses, certificate identity, DERP port (0 meaning 443), STUN port and flags, and the region's name, code and no-home flag, as Rust's `ServerConnInfo` does. Unrelated JSON metadata is ignored.
- A changed region increments its revision. The old connection is cancelled and joined before a replacement starts, so the two never overlap.
- A removed region is withdrawn; see <doc:RelayRegions#Restart-exhaustion-and-region-removal>.

## Connecting to a server

The production connector, ``NativeDERPConnector``, dials through `DERPRegionTransport` in `TransportNative`. Servers are tried in map order, skipping STUN-only servers and servers without a supported certificate identity (including valid but unsupported self-signed pins). For each server, its IPv4 and IPv6 addresses race for a TCP connection. Once TCP succeeds the attempt commits to that server: TLS is verified, including exact IP SAN matching for IP identities, and the HTTP upgrade runs on the same channel. A TLS, HTTP or DERP failure fails the attempt; it does not fall through to the next server.

Setup is bounded by `setupTimeout`, ten seconds by default, measured on the manager's injected clock and covering TCP, TLS, HTTP and DERP readiness.

The connector owns a noncopyable `NodeKeyPair` and gives each connection an explicit clone, so neither the manager nor its callbacks hold exported private bytes. Each connection runs its writer as a child task; a writer failure closes the socket to wake the receive loop, and the scope joins both.

## Restart exhaustion and region removal

These two lifecycle rules are deliberate corrections to the Rust reference (reference differences D7 and D8 below).

**Failure and restart.** A setup timeout, a connection that ends, and a send or receive error all fail the region's connection. The region restarts immediately, up to five times. The restart count resets once more than five seconds have passed since the previous restart. The next failure after five restarts exhausts the region:

- its phase becomes failed and its transport is withdrawn from `transports`;
- its queued batches are discarded, and later sends to it throw `MultiDERPError.retriesExhausted`;
- `onFailure` is called with the region ID.

A failed region recovers when a fresh control replacement snapshot arrives, its configuration changes, 60 seconds pass, or the host network changes. Each creates a new generation with a new transport ID and a fresh restart budget. The timed and network-change retries matter: without them, fast failures during a derper restart or after a wake spent the budget in milliseconds and the region stayed down until control happened to send a replacement. There is still no exponential backoff: an unreachable region costs six fast attempts per minute.

**Removal.** Removing a region from the map is terminal for its current generation: its work is cancelled and joined, its queued batches are discarded and its transport is withdrawn. Re-adding the region creates a fresh generation.

Every callback from a connection carries the region's generation token and configuration revision. Readiness, activity and received packets from an old generation are ignored, so a late result cannot resurrect a removed connection or overwrite its replacement.

## Sending and receiving packets

`send(contentsOf:via:)` queues one ordered batch on the region's `DERPOutboundBacklog`, part of the manager's actor-isolated state, and returns without waiting for the region to connect or for its writer. A sender, such as the timer or UDP receive path, therefore cannot be stalled by a region that is connecting or slow, or hold up traffic to other regions. The queue holds at most 32 destination batches; when it is full, the oldest batch is dropped and counted by the `swift_tailscale.derp.send.dropped` metric. `TailscaleNode` and the Tailcat runtime pass swift-metrics' bootstrapped `MetricsSystem.factory`, so the application's backend receives it. A batch queued on a dormant region wakes it.

The queue belongs to the region's generation, so its backlog survives a reconnect within that generation and is written by the next connection. Removal, retry exhaustion and stopping the manager discard it.

Each connection gets a fresh wake signal (`AsyncStream<Void>`, newest token only); its writer iterates `DERPOutboundBatches`, which on each wake takes every pending batch in one actor hop. Batches handed to a writer that never asks again (its connection failed) return to the front of the backlog for the next connection, so the batch being written when a connection failed may be sent twice; WireGuard's replay window discards a duplicate. The earlier queue guarded the same state with `Synchronization.Mutex`, whose contended futex handoff ThreadSanitizer on Linux cannot see; it reported an access race under concurrent relay streams. Actor isolation and the stream's runtime lock are visible to it. Acceptance is not delivery: a batch dropped from a full queue is lost, and a batch a failed connection had taken is sent again only if the next connection writes it before newer batches push it out. Sending to an unknown or withdrawn transport throws `MultiDERPError.unknownTransport`; sending to a region that has exhausted its retries throws `MultiDERPError.retriesExhausted`.

`send(_:)` accepts a borrowed dataplane `PacketBatch`. A short synchronous helper copies each packet into an owned NIO `ByteBuffer` before it is queued, so no borrowed view crosses an `await` and no lifetime override is needed. Received frames arrive as batches of ``DERPDatagram`` values whose payloads are slices of the decoded frame, with no further copy, and are delivered outside the manager actor.

A failing injected clock terminates the manager and publishes an empty transport map.

## A single connected relay

``DERPAdapter`` connects one already-connected `DERP.Client` straight to a `DataPlane`, without the manager. It checks that a batch targets its own transport, awaits each whole-frame write to keep order and backpressure, and passes the sender's node key as source context. That key is not WireGuard identity.

## Reference behavior

The manager follows tailscale-rs `ts_runtime::multiderp` (`mod.rs`, `uniderp.rs`) and `task.rs` at tailscale-rs v0.7.1, with its locked Kameo 0.21.1. Rust uses Kameo actor references, Tokio tasks, watch channels and shared locked queues; Swift uses one actor and scoped task groups. Transport-map coalescing matches Rust: despite its trailing-edge comment, Rust starts one 25-millisecond timer on the first change and does not extend it.

Two Rust lifecycle paths conflict with the requirement to recover from failures and clean up removed regions. Both are Rust runtime findings, not Go wire disagreements. No report has been sent upstream and no fixing revision is known.

- **D7, ordinary errors leave a region without a runner.** `uniderp::start_runner` logs an ordinary connection, send or receive error from `Runner.run` and returns. The `ts_runtime::Task` then stops normally, and Kameo's default `Actor::on_link_died` ignores normal exits, so `Uniderp` stays registered with no connection. `Multiderp::ensure_region` finds it and does not replace it, and an identical map after control reconnect does not restart it either; relay traffic can stay unavailable. A changed configuration does restart it, and panics take a different path. Swift instead restarts with Kameo's budget (five immediate restarts, reset after strictly more than five seconds), exposes exhaustion, and lets a fresh replacement snapshot recover.
- **D8, removal restarts the region.** Removing a region calls `ctx.stop()` on its `Uniderp`, which was spawned with Kameo's default permanent restart policy, so removal recreates it from its original arguments. Retained map delivery can stop the replacement again and consume the restart budget. Swift treats removal as terminal for that generation.

The open questions for the Rust team are whether ordinary runner failures should terminate or restart their region so supervision can recover them, and whether removal should unregister the child or use a policy that distinguishes removal from failure.

Reproduce D7 and D8 with the standalone probe, which builds the exact clean reference offline with its lockfile and runs `scripts/runtime/DERPLifecycleProbe.rs` against the real `Task` and Kameo without modifying either:

```sh
python3 scripts/references/rust-probes.py derp-lifecycle
```

It injects an ordinary error into a minimal region actor, uses actor requests rather than sleeps as completion barriers, and reports:

```text
CONFIRMED: connection task stopped normally; region remains alive without retry
CONFIRMED: normal region removal restarts the supervised region
```

This is supervision evidence, not a live-network or complete-runtime reproduction.

**D15, liveness.** tailscale-rs v0.7.1 has no DERP receive deadline (`ts_derp/src/client.rs`, "TODO handle KeepAlive timer") and ignores network changes, so after a roam, NAT expiry or sleep without a reset, the home relay stayed half-open: the node looked connected while peers' relayed packets and CallMeMaybe were lost, and direct paths fell back to the dead relay. Swift follows Go (tailscale.com v1.104.7):

- `derp.Client.Recv` fails after `recvTimeout(120 * time.Second)` against the server's 60-second keepalives. `DERPReadDeadline` closes the channel after 120 seconds without a received byte. It sits in front of TLS, so keepalive frames count, and it uses the event loop's clock (NIO's `IdleStateHandler` reads the wall clock). The ended connection is an ordinary failure, so the D7 restart rules apply; its budget resets after five healthy seconds.
- magicsock `maybeCloseDERPsOnRebind` closes a DERP connection whose local address is gone after a rebind. `MultiDERP.networkChanged(localAddresses:)` restarts such a connection as a revision change, which spends no retry. Go also pings the remaining connections with a three-second timeout; Swift leaves those to the read deadline.

`DERPReadDeadlineTests` checks the deadline on virtual time; `MultiDERPTests` checks the network-change restart and its retry budget.

**D14, sends do not wait.** Rust queues relay sends on an unbounded channel, so a region that cannot connect accumulates packets without limit. The earlier Swift handoff instead made each sender wait for the connection's writer, which let one connecting region stall the caller. Go magicsock (tailscale.com v1.104.5, `derpWriteQueueDepth`) queues 32 packets per region and drops the oldest when full. Swift follows Go's bound and drop policy; its element is one destination batch rather than one packet.

## Validation

- `MultiDERPTests`, `MultiDERPActivityTests` and `MultiDERPIntegrationTests` use a manual clock to cover demand-driven regions, home changes, idle boundaries, map coalescing, changed and removed regions, setup, send and receive failures, the retry budget, the non-waiting send queue and its oldest-first drops, cancellation and stale completions, and feed the transport map into `PeerRuntime`.
- `scripts/interop/live.py run derp` runs the Swift `DERPInterop` executable against two stock Go `derper` processes pinned by `Validation/Interop/GoDERP`, with test-only CA roots. The two-region scenario exchanges packets of 0, 1, 64, 1,420 and 65,536 bytes in both directions and checks idle closure and reopening, home persistence, retry exhaustion after server termination, and recovery after an unchanged replacement map. Set `SWIFT_TAILSCALE_DERP_INTEROP_BIN` to run a sanitizer-built executable.
- `python3 scripts/benchmarks/bench.py run derp-packets NEW_SNAPSHOT`, then `python3 scripts/benchmarks/bench.py guard PREVIOUS NEW_SNAPSHOT --filter '^derpPacket\.'`, measures packet framing, retention and serialization against matched Rust. These kernels do not measure the manager's actor, channel or socket scheduling.
