# Discovering the mapped endpoint

Probe STUN servers from the shared traffic socket and publish the node's public UDP endpoint to control.

## Overview

``STUNRuntime`` keeps the node's *mapped endpoint*, the public address and port a NAT assigns to its UDP socket, current, and advertises it to control beside the node's local addresses. Peers then try that endpoint for direct paths. The request and reply formats, and which replies are believed, are described in <doc:/documentation/TransportNative/STUNMessages>.

The runtime is an actor driven by one structured runner, ``STUNRuntime/run(send:onMeasurement:onEndpoints:onControlError:)``, which the caller runs as a child task. Packet delivery and DERP map replacement can enter the actor while that runner waits for I/O or the injected clock. All timing uses the injected `Clock`, so tests control every deadline.

## When probes run

- A probe round tries the map's servers one after another and stops at the first reply. Each request has a three-second deadline.
- Rounds repeat every 20 seconds. A round that overruns skips the ticks it missed instead of replaying them.
- A map that gains servers after having none probes immediately rather than waiting for the next tick.
- Replacing the DERP map cancels in-flight DNS lookups and probes and invalidates their results, then resolves the new servers.
- A change of local endpoints, which means a network change, probes immediately (S2). The last mapped endpoint is dropped, and a request still waiting for its answer is abandoned, so neither it nor a late reply can publish the old network's address beside the new local endpoints. If the home gateway changed too, its port mapping is dropped in the same step, and a late report about the old gateway is ignored; a mapping on an unchanged gateway stays.
- A round in which no server answers withdraws the last mapped endpoint (S2).

## One transaction

Each probe draws a fresh ``/TransportNative/STUNTransactionID`` and records it as pending *before* sending, so an immediate reply cannot be lost. Three child tasks then race: the send, the reply and the deadline. A completed send does not end the race; only a reply, the deadline or a failure does.

A reply completes the transaction only if it decodes, arrived on this runtime's direct UDP transport, belongs to the current map revision, arrived before the deadline and carries the pending transaction ID. Everything else, including a second reply, is dropped. Batches that arrived through a DERP relay never reach the decoder. The reply's source address and port are not compared with the server's: the transaction ID is the correlation.

The runner starts no detached or unstructured tasks; cancelling it joins every child and clears the pending transaction and timer. Each race gets a new `AsyncStream`, because cancelling a stream's iterator also ends that stream, and reusing it for a later wakeup would return immediately and spin. A failing clock ends the runner with ``/TransportNative/STUNError/clockFailed``, distinct from a timed-out probe or cancellation.

## Publishing endpoints

Publication combines the caller's local endpoints with the mapped address, tagged as a STUN endpoint, and keeps the port the server reported; the locally bound port is never substituted. A port mapping on the home gateway (<doc:/documentation/TransportNative/PortMapping>) is listed before it, and an address both report is listed once, as the mapping. Publication runs after a successful probe and whenever the local endpoints or the port mapping change. The list goes to path discovery through `onEndpoints` and to control through `ControlLifecycle.updateEndpoints`, which changes only endpoint state, so the separately measured DERP preference and latencies survive. Control keeps the endpoints while disconnected and sends them with the next poll.

## The shared socket

``DirectUDP`` owns the node's direct UDP socket and runs three joined children on it:

- the STUN runner, whose requests go out through the shared writer;
- outgoing WireGuard and Disco datagrams; a transient send failure drops the datagram, as Rust does, rather than ending the socket;
- the receive loop, which classifies each datagram, hands STUN batches to ``STUNRuntime`` and everything else to the caller.

There is no separate probe socket, because a second socket would usually get a different NAT mapping from the one peers need. Transient socket failures are recovered underneath all three children without restarting STUN or path discovery.

## Toolchain constraints

Two choices exist only because of the current compiler:

- **Addresses cross `await` as NIO `SocketAddress`**, not as the decoder's numeric result. On Swift 6.4.1 for Linux arm64, passing a value containing a nested `UInt128` address to an async `@Sendable` callback crashes with SIGSEGV. The standard-library-only probe below reproduces it; a `UInt64` control passes. The decoder stays numeric and its result is converted synchronously before any suspension. When both `UInt128` modes exit 0 on an adopted toolchain, record the closure here and reconsider this boundary; a passing probe does not require abandoning `SocketAddress`.

  ```sh
  swiftc -parse-as-library -swift-version 6 -strict-concurrency=complete \
    -strict-memory-safety -enable-experimental-feature Lifetimes \
    scripts/runtime/STUNCaptureProbe.swift -o .build/stun-capture-probe
  .build/stun-capture-probe
  .build/stun-capture-probe --array
  ```

- **Batches are decoded one packet at a time.** The packet batch is noncopyable. Swift 6.4.1's lifetime checker rejects passing a span projected through the consumed batch straight into an actor method, so a helper borrows a single packet and returns the owned decoded reply. Nothing is copied and no checker override is needed.

## Reference behavior

The runtime follows Rust `ts_runtime::{stunner,direct}` (tailscale-rs v0.7.1): the same 20-second refresh and three-second deadline and the same lack of a source-address check. Server order is made deterministic, which Rust's `HashMap` leaves unspecified.

**S2**. Rust probes only on its 20-second tick and keeps the last mapped endpoint after a failed round, so after a network change the node advertised the previous network's public address for up to 20 seconds, or indefinitely if STUN failed on the new network; peers spent probes on it (no path could form without an authenticated Pong). Go's advertised endpoints come from the latest netcheck report, which a network change refreshes. Swift drops the mapping and probes as soon as local endpoints change, and withdraws it after a round with no answer; `STUNRuntimeTests` covers both. A single lost round now withdraws the endpoint until the next answer, as in Go. The decoding policy follows Go; see reference difference S1 in <doc:/documentation/TransportNative/STUNMessages>.

## Validation

`python3 scripts/interop/live.py run stun` runs the production socket against a pinned local Go STUN server behind a two-socket UDP forwarder that rewrites the client's source address and port. It checks that the translated endpoint is published to control and that an ordinary Disco-shaped datagram leaves from the same socket and mapping. It accepts `--asan`, `--tsan` and `--skip-build`. This is an application-level translation fixture, not a kernel NAT; kernel NAT topologies belong to the connectivity acceptance runner.

## Topics

### Runtime

- ``STUNRuntime``
- ``DirectUDP``
