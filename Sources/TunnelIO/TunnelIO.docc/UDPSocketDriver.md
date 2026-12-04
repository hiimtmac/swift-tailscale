# UDP sockets and batching

Bind WireGuard's UDP socket, move datagrams in batches with kernel offload, and drive an endpoint from structured tasks.

## Overview

The protocol engine, ``/Tunnel/Endpoint``, never touches a socket (see <doc:/documentation/Tunnel/TunnelEndpoint>). ``UDPDriver`` supplies the socket side with SwiftNIO: it binds and configures a datagram channel, builds outgoing datagrams with *generic segmentation offload* (GSO, where the kernel splits one large buffer into equal-size datagrams) and splits incoming *generic receive offload* (GRO) aggregates back into datagrams. It also provides ``UDPDriver/run(endpoint:socket:addresses:commands:delivered:clock:unixTime:)``, a complete single-socket driver. The node binds its sockets with the same configuration and uses the same send builder, but owns them through ``RecoveringUDPSocket`` (see <doc:UDPRecovery>); the standalone driver serves the kernel WireGuard interop probe and tests.

## Configuring a socket

``UDPDriver/bind(host:port:)`` and ``UDPDriver/wrap(_:)`` set up every socket the same way:

- a fixed 65,535-byte receive buffer, so any datagram fits;
- ``UDPDriver/readsPerCycle``, 16 reads per readiness event instead of NIO's 4, so each read cycle forms a larger batch;
- a 7 MiB request for both `SO_RCVBUF` and `SO_SNDBUF`. The default of about 208 KiB on Linux drops bursts from several concurrent TCP windows. A refused size, as on Darwin above `kern.ipc.maxsockbuf`, keeps the OS default;
- GRO with segment-size reporting where NIO reports kernel support; a refusal keeps per-datagram reads;
- a read batcher that delivers each NIO read cycle as one ordered `[AddressedEnvelope<ByteBuffer>]`, slicing a GRO aggregate into its original datagrams without copying. Delivering datagrams one at a time cost several actor round trips per packet.

Configuration runs synchronously on the channel's event loop, as NIO requires for pipeline changes; all later I/O uses the scoped `NIOAsyncChannel` API.

## Coalescing sends

``UDPDriver/datagrams(for:to:offload:switches:)`` turns one destination's ordered packets into datagrams. When offload is enabled, a run of equal-size packets, which a single shorter packet may end, shares one buffer whose metadata carries the segment size; the kernel sends the original datagrams. A run holds at most 16 segments and at most 65,507 bytes. Linux accepts 64 segments, but one dropped 64-segment buffer can remove a whole TCP window, leaving no duplicate ACKs to trigger fast retransmission.

``UDPSegmentationOffload`` is the switch. ``UDPSegmentationOffload/shared`` starts enabled where NIO reports support and is turned off process-wide the first time the kernel rejects a segmented send; see <doc:UDPRecovery#Segmentation-rejection>. Tests inject their own instance so they cannot disable offload for unrelated sockets.

## Control's offload switches

A node's own map entry can carry three Go node attributes that work around Linux kernel offload regressions without a client release (Go capability versions 140 and 141). ``UDPOffloadSwitches`` holds them and ``UDPOffloadControl`` shares one node's current values with its senders and sockets:

- `disable-udp-gso` sends every packet as its own datagram.
- `never-gso-equal-tail` ends each run of equal-length segments with a 1-byte `0x07` datagram, so the kernel always sees a shorter final segment. A run then holds 15 segments and 65,506 bytes, and a 1-byte packet is never coalesced. A run that already ends shorter gets no sentinel. Message type 7 is not WireGuard and one byte is below every message size, so receivers drop it.
- `disable-udp-gro` turns kernel receive aggregation off. ``RecoveringUDPSocket/applyReceiveAggregation()`` sets the option on the open socket, and every socket generation applies the current value as it starts.

The node reads them from every map that carries its own entry. Tailcat has no control plane and keeps every offload the kernel allows.

## Running an endpoint

``UDPDriver/run(endpoint:socket:addresses:commands:delivered:clock:unixTime:)`` takes ownership of an endpoint and a socket and returns only when both are finished with:

- One child task reads socket batches and another reads ``UDPCommand``s. Both feed a single `AsyncChannel` of events consumed by the loop that owns the endpoint, so the endpoint never needs a lock.
- The loop races the next event against the injected clock, sleeping until the end of ``/Tunnel/Endpoint/nextDispatchRange``. It joins the losing task, keeps an event that was already taken from the channel even if the timer finished first, dispatches due timers and re-reads the deadline after every change.
- Cancelling an `AsyncChannel` waiter removes only that waiter, unlike cancelling an `AsyncStream` iterator, which ends the stream. The socket readers are long-lived children rather than repeatedly cancelled iterators.
- Stopping, cancellation or a socket error joins every child, closes the socket and finishes the command and delivery channels. NIO's event-loop threads belong to its process-wide singleton.

Peer addresses come only from the caller, initially and through `UDPCommand.setAddress`; a packet for a peer with no address is dropped. No address is learned from an incoming packet, authenticated or not. Roaming belongs to the dataplane, as in Rust, where routing is a separate layer.

Commands and deliveries both use rendezvous backpressure: a send completes only when the other side takes the value. The application must therefore keep draining `delivered` while it submits commands; a task that stops reading deliveries until its own command is accepted deadlocks against the driver. A completed `send` means the command reader accepted the command, not that the endpoint processed it. Cancelling the parent task still interrupts suspended sends and closes the socket.

Datagrams are copied once at this boundary, between NIO's copyable `ByteBuffer` and the endpoint's uniquely owned ``/Tunnel/Packet`` storage, through NIO's safe span accessors. Neither module uses `unsafe` code or imports Foundation.

## Reference behavior

Reference difference **U1**. Swift requests 7 MiB send and receive buffers, as Go magicsock does (`socketBufferSize = 7 << 20`), and keeps the OS default when the request is refused, as Go does. Rust (tailscale-rs v0.7.1, `ts_runtime`) sets no buffer size.

Reference difference **U2**. Swift coalesces sends with GSO (16 segments) and splits GRO aggregates on receive, following wireguard-go's Linux batching, and falls back to plain datagrams after a kernel rejection. Rust sends and receives one datagram per system call. Both offloads are used only when NIO reports kernel support.

Reference difference **U6**. Swift follows Go v1.106 magicsock and `net/batching` for control's three switches, including the sentinel's batch and payload reservations. One mechanism differs: Go rebinds its UDP sockets and re-runs STUN when `disable-udp-gro` changes, because its socket fixes GRO when it is created. Swift sets the option on the open socket, so the port and its discovered endpoints are kept. Rust has none of the switches.

The 16-datagram read cycle and batch delivery are internal scheduling; Rust drains its socket until `WouldBlock` and groups by sender.

## Validation

`Tests/TunnelTests/UDPDriverTests.swift` runs real loopback sockets: packet exchange, orderly and idle shutdown, and retry and cancellation on a manual clock. `UDPSegmentationTests.swift` covers run building and its segment and payload limits, ports Go's `Test_linuxBatchingConn_coalesceMessages` sentinel cases and checks that a received sentinel is dropped; `UDPRecoveryTests` checks the receive switch on a real socket and `UDPOffloadSwitchesTests` the map attributes; `UDPReadCapacityTests.swift` checks that full-size datagrams and bursts keep their boundaries over IPv4 and IPv6. The kernel WireGuard check, `scripts/interop/live.py run wireguard`, is described in <doc:/documentation/Tunnel/TunnelEndpoint>. These results are Linux arm64; `TunnelIO` is not an Embedded or Wasm target, and other hosts have not been validated.

## Topics

### Driver

- ``UDPDriver``
- ``UDPCommand``
- ``UDPDriverError``
- ``LocalPacket``

### Offload

- ``UDPSegmentationOffload``
- ``UDPOffloadSwitches``
- ``UDPOffloadControl``
