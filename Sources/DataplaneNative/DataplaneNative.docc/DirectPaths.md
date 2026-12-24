# Discovering and selecting direct paths

Probe a peer's candidate UDP endpoints with authenticated Disco Pings, route over the fastest one that answers, and fall back to DERP when it stops answering.

## Overview

A *direct path* sends encrypted traffic to a peer's UDP address and port instead of through a DERP relay. A *candidate* is only an address that might work: the peer's endpoints from control, or a source address an authenticated Disco message arrived from. An authenticated Ping and Pong prove that a candidate answers and measure its round-trip time (RTT). See <doc:AuthenticatedDisco> for how packets are authenticated and how Pongs are matched.

Path discovery runs inside ``PeerRuntime``. Each active peer has a small `PeerPath` value holding its round, successes, seen endpoints and heartbeat state. Without a selected direct path, routing uses the peer's home DERP transport, or nothing when that transport is unavailable.

## Which peers are probed

Only peers with recent outgoing traffic, as recorded by the dataplane's `PeerActivity`, keep discovery state; a peer that becomes inactive or is removed loses its path and pending transactions. Probing needs three inputs: a configured local Disco key, the peer's Disco key, and at least one local endpoint to advertise.

The first time those inputs are usable, a round starts at once. Later rounds start on five-second boundaries that keep their original phase: missed intervals are skipped rather than replayed, so a step delayed to second 23 schedules the next boundary at 25, not 28.

## Running a probe round

Each round:

1. Sends a CallMeMaybe over DERP listing the local endpoints. If the peer's home region has no transport, the CallMeMaybe is dropped but UDP probing still proceeds; relay availability is not a probing condition.
2. Sends a Ping to each candidate in the deduplicated union of the peer's control endpoints (those whose interface scope resolves locally) and its seen endpoints.

A Pong counts only if it matches the current round and arrives before the next boundary. Late Pongs are discarded even when the scheduled step has not resumed yet. A late authenticated origin can still become a candidate for a later round; it cannot supply a current RTT or restore a route by itself.

Seen endpoints are authenticated UDP sources reported by the exchange, including those prompted by CallMeMaybe assistance Pings. An endpoint stays a candidate through age 30 seconds and is collected at the next boundary after that. Merely being advertised does not make an endpoint a candidate.

A peer keeps at most 100 learned sources. When the table is full, sources older than 30 seconds are dropped first; otherwise the new source is ignored, neither seen nor probed, and existing candidates keep their place. Replaying one captured packet from many spoofed addresses therefore cannot grow state or probes without bound (DX5).

## Selecting at a boundary

At each boundary the completed round's lowest-RTT success becomes the peer's direct path. Ties are unspecified. A Pong does not change routing by itself during a round except through the prompt first-path and trust rules below. If the completed round had no success, the direct path is withdrawn and the peer falls back to DERP; see <doc:DirectPaths#Withdrawal-after-a-failed-round>.

## Withdrawal after a failed round

Every boundary recomputes the best path, so absence is a result too. A round with no successful Pong withdraws the previous direct route, and the route builder then uses the peer's home DERP transport. No fallback region selection is added. This is reference difference D9.

## Prompt first path

Between boundaries, two events wake discovery early:

- A newly seen authenticated source is pinged within the current round, at most once per round.
- The first successful current-round Pong for a peer with no direct path installs that path immediately.

Boundaries keep their role: they choose the next round's candidates, reselect the lowest RTT and apply the D9 withdrawal. This is reference difference D12. Only Pongs received over UDP count (DX4).

## Heartbeat and path trust

While a peer is active, its selected direct endpoint is pinged every three seconds, unless a boundary probe is due within half a second. Each Pong records when that endpoint last answered.

- When the selected endpoint's last Pong is 6.5 seconds old, the route moves to DERP at once instead of waiting for a failed round, and the stale success cannot re-adopt it.
- Heartbeats continue to the withdrawn endpoint. Its next Pong re-adopts it through the prompt first-path rule.
- With three-second heartbeats, a switch needs two consecutive lost Pongs.

The discovery deadline is the earliest of the next boundary, the next heartbeat and the selected path's trust expiry. This is reference difference D13. Only Pongs received over UDP refresh trust (DX4).

## Running discovery

`runPathDiscovery(transport:send:onError:)` is a caller-owned asynchronous operation, composed beside the packet, relay and traffic-socket runners. A second concurrent call throws `PeerRuntimeError.alreadyStarted`. Each iteration computes a synchronous step, then one task group runs three children: sending the step's datagrams, a wakeup for configuration or activity changes, and a sleep until the discovery deadline. A wakeup or deadline ends the iteration once the step's datagrams are sent; the remaining children are then cancelled and joined.

- The wakeup stream is installed before the step produces packets, so an endpoint update during a suspended send cannot be lost.
- Ordinary wakeups (a new endpoint, a first Pong, the round deadline) let the prepared batch finish. Its endpoints are already marked probed, so cancelling it left later peers on DERP until the next five-second round. Peer removal and shutdown still cancel the rest of the batch; unanswered candidates are retried by normal probing.
- An unexpected clock failure ends the runner with `PeerRuntimeError.clock` and releases discovery state.
- There are no detached tasks or locks. The `send` callback must cooperate with cancellation, like the existing I/O APIs.

Netmap application, result association and route replacement have no suspension point, so removing or rekeying a peer cannot interleave with installing its path.

Local endpoints come from ``STUNRuntime`` through ``DirectUDP``, which forwards the combined interface and STUN-mapped list to `updateDiscoveryEndpoints(_:)`. CallMeMaybe therefore advertises the mapped address and port learned on the traffic socket. The CallMeMaybe list carries only wire addresses, without interface scopes; direct destinations keep theirs.

### Ownership

The noncopyable exchange still owns the private key and outstanding transactions; discovery probes only add a round and a deadline. Packets cross the asynchronous boundary as ``PathDiscoveryDatagram`` values holding owned NIO `ByteBuffer`s, matching ``DERPDatagram``. Arrays and dictionaries keep this five-second control loop simple; staging and handoff allocate, and no zero-allocation claim is made for discovery.

`C: Clock<Duration>` lets tests drive `PeerManualClock`, while production uses `ContinuousClock`. A `where Address == DiscoAddress` extension confines the native UDP and DERP runner to that endpoint type without changing the generic routing APIs.

### Toolchain constraint

On Swift 6.4.1 for Linux arm64, capturing a `Control.Endpoint` directly in a child task crashes (`__swift_initWithCopy_strong`, SIGSEGV), the same nested `UInt128` layout defect described in <doc:STUNProbing#Toolchain-constraints>. The endpoint callback and the test fixtures therefore pass endpoint arrays. Remove this note when the probe in that article passes on an adopted toolchain.

## Reference behavior

Discovery adapts tailscale-rs `ts_runtime::{path_discoverer, disco, direct, route_updater}` at tailscale-rs v0.7.1; those modules have no unit tests to port, so the Swift suites keep the Rust paths in their names. Rust runs a supervisor and one actor per active peer, each with endpoint, transaction and latency hash maps; Swift keeps one value per peer in the existing actor. The five-second cadence with Tokio's `MissedTickBehavior::Skip`, boundary-time lowest-RTT selection, the 30-second seen-endpoint lifetime, CallMeMaybe before Pings, untracked CallMeMaybe assistance and home-DERP fallback all match Rust. Rust also declares an `endpoints_cmm` set that it never populates; Swift does not add one.

Go magicsock sends Pings before CallMeMaybe. Reordering Swift's sends was tried against the NAT fixture race and did not help, because UDP sends are asynchronous hand-offs whose issue order does not fix wire order, so no divergence was adopted.

Three bounded departures from Rust change when paths are adopted or dropped. None is a wire disagreement.

### D9 withdrawal

At the pin above, `PeerPd::start_probes` calls `previous_probe_latencies.clear()` before reading `latencies_was_empty`, so that flag is always true. When a round gets no replies the new map is empty too, the emptiness comparison is false, and no `PeerBestPath { ep: None }` is published. `PathDiscoverer.best_paths` keeps the old direct route, which the route updater prefers over an available home DERP route through any number of failed rounds. Removal, inactivity or a later success can still change it.

Swift publishes every round's best path, including none. Moving the emptiness check before `clear()` would not be enough: it would fix the nonempty-to-empty transition but suppress winner changes when both rounds succeed. The question for the Rust team is whether every completed generation should publish its best path and let the existing deduplication suppress unchanged routes. No report has been sent upstream.

Reproduce the reference behavior with:

```sh
python3 scripts/references/rust-probes.py path-discovery
```

The runner verifies a clean pinned checkout, builds it offline with its lockfile and one Cargo job, copies `path_discoverer.rs` verbatim and appends `scripts/runtime/PathDiscoveryProbe.rs` inside the module so private state can be seeded. It calls the real `start_probes` and `gc_seen_endpoints`, seeds the successful states that Pong reception produces, and observes bus publications with FIFO barriers instead of sleeps. It checks initial probing, a 5 ms versus 20 ms winner, three failed rounds that publish no withdrawal, later recovery, and collection of an endpoint older than 30 seconds. It does not exercise real timers, packet exchange or the complete Rust runtime. The discovery module and probe forbid unsafe code; Swift never builds or links the executable.

### D12 prompt first path

At tailscale-rs v0.7.1 through v0.8.1, unchanged from `5dfd5a0`, `IncomingDiscoMsg` records an authenticated source in `seen_peer_endpoints`, but the source is pinged only at the next `PROBE_PERIOD` boundary; a successful Pong only marks the probe `Success`, and `start_probes` publishes the best path at the boundary after that. A peer that first hears from a NAT'd peer can stay on DERP for up to two periods. Go magicsock answers a Ping from a new source at once, and `handlePongConnLocked` adopts a better address as soon as its Pong returns.

Swift adopts the Go-informed rule in <doc:DirectPaths#Prompt-first-path>. Five-second rounds, candidate collection, CallMeMaybe assistance, boundary-time reselection and D9 are unchanged. Before the change, six-second application cells across the one-sided NAT stayed partly on DERP; after it they went direct in every sample. The `PathDiscoveryTests` cases `promptFirstPath()` ("A first successful Pong installs a direct path before the boundary ...") and "A newly seen authenticated source is probed within the current round, once" pin the behavior; both failed on the previous code.

### D13 heartbeat and trust

The same Rust revision pings only at `PROBE_PERIOD` boundaries, so with D9 alone a dead direct path is withdrawn 5–10 seconds after it fails. Go v1.104.5 `wgengine/magicsock` pings the best address every `heartbeatInterval` (3 s) while the session is active, trusts it for `trustUDPAddrDuration` (6.5 s) after each Pong, and sends over both UDP and DERP while an address is untrusted (`addrForSendLocked`). In a measured UDP blackhole, a Go sender moved to DERP after about four seconds while Swift kept acknowledging over the dead path until its boundary withdrawal, stalling the transfer.

Swift adopts the rule in <doc:DirectPaths#Heartbeat-and-path-trust>. One difference from Go remains: while the path is untrusted Go sends on both paths, whereas Swift switches to DERP, because its route holds one destination. The `PathDiscoveryTests` cases `heartbeatTrust()` ("A direct path without a Pong for 6.5 s moves to DERP before the boundary; a heartbeat Pong restores it") and "One lost heartbeat keeps a direct path that answers the next probe" pin the behavior. Across a UDP blackhole a Swift receiver now follows the Go sender to the relay within the trust window and returns promptly when the path recovers.

### DX5 bounded candidates

Rust records every authenticated UDP source as a seen endpoint, with no limit or deduplication (`path_discoverer.rs:552`, 30-second `SEEN_ENDPOINTS_TIMEOUT` at `:169`), and its responder answers every Ping. Go learns candidates only from Pings, suppresses a repeated Ping transaction per source (`lastGotPingTxID`, `endpoint.go:1810-1823` and `magicsock.go:2631` at v1.104.5) and, once a peer has more than 100 entries, prunes runtime-learned candidates whose last Ping is older than `sessionActiveTimeout` (45 s, `magicsock.go:4069`). Before this change, one captured packet replayed from N spoofed sources grew Swift's state by N per peer and caused N prompt Pings, N more at each boundary for 30 seconds, and N reflected Pongs for replayed Pings.

Swift adopts Go's repeated-Ping suppression for UDP sources and bounds both the seen table and the remembered Ping sources at 100 per peer. The bound is hard: Go's prune still grows within 45 seconds. Sources older than Rust's 30-second lifetime are collected first, then new ones refused, which keeps D12/D13 timing and Rust's lifetime unchanged. Learning from any authenticated UDP message is retained from Rust rather than Go's Ping-only rule, because CallMeMaybe assistance learns a peer from the Pong replies to its untracked Pings, and attackers can replay Pings anyway. During an active replay a legitimate new source can be refused until the attacker's entries go 30 seconds without refresh; control endpoints and the selected path are unaffected. Reflected Pongs stay one per new source, as in Go: reflection without amplification.

### Reviewing path_discoverer.rs

On every Rust reference review, inspect `path_discoverer.rs` and the route updater for changes to probe scheduling, seen-endpoint handling, best-path publication, heartbeats, path trust or expiry, and read the commit messages and discussion.

- If Rust adopts prompt probing, prompt adoption or heartbeats, align with its implementation details.
- If Rust explains why selection must wait for a boundary, or why a path should stay until a whole round fails (for example flapping under loss, NAT pinhole timing or rate limits), reassess D12 or D13: emulate the reason, or revert to the boundary-only schedule or D9-only withdrawal.
- If Rust fixes D9, compare its publication rule with Swift's.

`path_discoverer.rs` is unchanged from `b44db0da` through tailscale-rs v0.7.1. From `850e4b7` (unchanged through v0.8.1) it reads a peer's endpoints from the Rust KV store instead of the peer-state message; the endpoint set, probe schedule, heartbeat and trust logic are unchanged, so D9, D12 and D13 remain.

## Validation

- `PathDiscoveryTests` covers inactive peers, missing keys and local endpoints, candidate deduplication, CallMeMaybe contents and assistance, boundary-time lowest RTT, withdrawal and recovery, stale transactions before a delayed timer, skipped intervals, the 30-second seen boundary, replacement, removal, renewed activity, the D12 and D13 rules, relayed Pongs (DX4) and the 100-source bound (DX5).
- `PathDiscoveryTaskTests` runs the real structured runner on manual time: duplicate runners, cancellation, removal and shutdown during a suspended send, clock failure and endpoint updates during I/O. Readiness uses explicit events and clock barriers, not settling sleeps.
- `python3 scripts/interop/live.py run path-discovery` runs `PathDiscoveryLiveTests` against a pinned local Go peer that answers round one, drops round two and answers round three; Swift asserts the selected transport at each boundary is DERP, UDP, DERP, UDP, then checks cancellation cleanup. Add `--asan` or `--tsan`, and `--skip-build` to reuse the validation cache. The Go peer waits for both its completion marker and all four authenticated CallMeMaybes, because DERP may deliver them out of order; the CryptoPrimitives article on NaCl boxes records that harness correction. A round is a five-second generation, not a Ping: the peer numbers each Ping by its time since the first, in windows that open one second before each boundary, so both the boundary probe and the D13 heartbeat three seconds later fall in the same round with a second's margin, and it answers every Ping outside round two. Before this correction it counted Pings, so the round-one heartbeat became "round two" and was dropped, the round-two probe was answered and the peer then stopped reading. Swift correctly kept UDP at the third boundary and fell back at the fourth when trust expired, failing both assertions. With D13 the expected sequence still holds: round one's Pong installs UDP early (D12); round two's lost probe and heartbeat expire trust (D13) or withdraw at the boundary (D9); round three's Pong restores UDP. This is local IPv4 evidence, not kernel NAT traversal, IPv6, a public tailnet or application throughput.
- `python3 scripts/interop/live.py run connectivity` exercises IPv4, IPv6, kernel NAT and forced-relay topologies; `--application tcp` and `--application udp` add application traffic.
- `scripts/benchmarks/bench.py run peer` and `scripts/benchmarks/bench.py run disco --crypto` measure the consumer kernels; they do not measure the complete discovery actor, scheduling or sockets.
