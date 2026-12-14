# UDP sockets

Send and receive whole UDP datagrams through scoped, uniquely owned sockets.

## Overview

UDP carries independent messages. One send supplies one datagram and one receive consumes one; an empty datagram is valid data. A successful send means the datagram was accepted into local buffering, not that a peer received it, and nothing retransmits a lost datagram.

``UserspaceStack/withUDPSocket(at:body:)`` waits for the stack's runner, binds a socket, lends it to `body` and closes it when the body returns, throws or is cancelled. The close happens in the actor at scope exit; no task is launched from `deinit`. ``UserspaceStack/openUDPSocket(at:)`` instead hands ownership to a caller that promises to call `close()` itself, which the public node facade uses.

``UDPSocket`` is `~Copyable`: only its owner can receive or close it. Its ``UDPSocket/sender`` is a copyable ``UDPSocketSender`` for structured child tasks that send while the owner receives. A sender cannot close the socket. Using it after the owning scope ends fails with `invalidSocket` (or `closed` once the whole stack has stopped), even if a new socket reuses the same slot, because every ``UDPSocketHandle`` carries a generation number.

## Sending

`send(_:to:)` consumes a `Packet` payload. The stack validates, in the reference wrapper's order:

1. the destination has the socket's address family (`wrongIPVersion`);
2. the payload fits the socket buffer, 4,096 bytes by default (`packetTooLarge`);
3. the destination port is nonzero and the address is specified (`unaddressable`).

A full transmit buffer suspends the caller until the runner drains it. The runner builds the UDP header, computes the checksum (a computed zero is sent as `0xffff`) and dispatches through the interface's MTU and fragmentation rules (<doc:IPInterface#Fragments>). An accepted datagram can therefore still be dropped later, for example an IPv6 datagram larger than the MTU, as in the reference.

## Receiving

`receive(maximumLength:)` suspends until a datagram arrives and returns a ``UDPDatagram`` with the payload, the sender's ``UDPEndpoint`` and, when a positive `maximumLength` cut the message, its original length in `truncatedLength`. The discarded suffix is gone; it never appears as another message. A zero or negative limit fails with `zeroBuffer` before consuming anything. Rust's convenience API only logs truncation; Swift returns the original length the wrapper's command response carries. `receiveBytes(maximumLength:)` returns the same datagram in an `[UInt8]`.

## Binding rules

These follow the pinned wrapper and differ from common host-socket habits:

- Port zero is rejected with `unaddressable`. The wrapper has no ephemeral UDP port allocator, and none is invented here. (TCP connections do allocate dynamic ports; see <doc:TCPStreams>.)
- Duplicate binds are allowed. The first matching socket in slot order consumes the datagram, even when its receive buffer is full; it never spills into a later bind.
- Binding `0.0.0.0` or `::` keeps that specific address. The wrapper does not expose smoltcp's separate port-only wildcard bind.
- A matching UDP socket receives a datagram even when a raw socket also observes it. Raw handling only suppresses the port-unreachable error.
- A socket's endpoint keeps its address family. Disco's endpoint type normalizes IPv4-mapped IPv6 addresses, which would erase the distinction the wrong-family check needs, so ``UDPEndpoint`` is a separate type.

## Storage and scheduling

Rust keeps two smoltcp packet rings per socket inside its `SocketSet` and reaches them through a command channel; pending commands are retried after device progress, and `Drop` attempts a nonblocking close command.

Swift keeps the same byte and message capacities in `UDPSocketState`, inside the ``StackInterface`` that the ``UserspaceStack`` actor owns. The actor serializes socket access directly, so no second command bus is needed. A caller suspends on an empty receive buffer or a full send buffer, letting the runner and other callers progress. Cancellation finishes the wait and removes it; stack shutdown releases every ring and wakes every waiter. A suspended receive resumes only when its own socket has a datagram, is closed or the stack shuts down, like the TCP waits in <doc:TCPStreams>; waking every receiver on every stack event made 64 idle sockets slow one socket's delivery about 28-fold (`sync.udpWaiters64x256`, 78 to 3.5 ms for 256 datagrams). A full send buffer still rechecks on every change: it is rare, and an exact readiness test would duplicate the ring's padding rules.

Each direction is a `UDPBuffer`: the raw-socket byte ring plus a parallel metadata ring. Wrapping the byte ring consumes a padding entry, even for an append that then fails, but the metadata ring records only successful messages, so padding never acquires a sender or appears as an empty datagram. This reuses the reviewed ring at the cost of a second allocation per direction.

Ownership annotations express who may close or reuse storage; they say nothing about heap allocation. Endpoints and handles are ordinary copyable values, and `throws(NetstackError)` keeps failures typed. No unsafe code or lifetime override is used.

## Toolchain constraints

The copyable sender exists partly because Swift 6.4.1 hit a SIL ownership assertion (`copy_addr` of a `no_consume_or_assign` value) when `async let` captured the borrowed noncopyable socket. The separate capability also states a useful distinction between owning a socket's lifetime and sharing its send path, so keep it even once the compiler accepts the capture. Swift 6.4.1 also erases an `async let` child's typed error when it is awaited; tests catch that boundary explicitly while production methods keep typed throws.

## Reference behavior

Reference difference **N1**. Swift validates IPv6 UDP checksums with full checksum arithmetic, like Go, and rejects an IPv6 datagram whose checksum field is zero unless the arithmetic is still valid. smoltcp's `UdpPacket::verify_checksum` returns true for a zero checksum before looking at the address family, so the pinned Rust stack accepts the omitted checksum IPv6 forbids. Go is the wire authority, so Swift follows it for this one receive check; ordinary IPv4 checksum omission remains accepted and encoding is unchanged.

| Input | Rust (tailscale-rs v0.7.1, smoltcp 0.14.0; fixture recorded at `0d41a6ff725c`) | Go (gVisor in Tailscale v1.104.1) and Swift |
| --- | --- | --- |
| `udp6/zero-checksum`: zero field, invalid sum | Delivers `abcdef` | Rejects |
| Same bytes with checksum `0x170f` | Delivers | Delivers |
| Zero field, last payload word `0x7c75` (valid sum) | Delivers | Delivers |

The frozen fixture keeps Rust's accepted result for `udp6/zero-checksum`, and `UDPDifferentialTests` separately expects Swift to reject it. `GoConnectivity --udp-checksum-probe` reproduces all three Go results. No broader receive difference is selected. Open question for upstream: should the zero-checksum shortcut in `verify_checksum` apply only to IPv4? No message has been sent.

Ported reference tests keep their original names and inputs: `tests/udp.rs::udp_by_steps`, `tests/udp.rs::cancel_safety` (`UDPCancellationTests`) and `tests/wrong_ip_version.rs::mismatched_ips_udp`, plus smoltcp's applicable `test_bind_unaddressable`, `test_send_unaddressable`, `test_send_dispatch`, `test_recv_process`, `test_send_large_packet`, `test_process_empty_payload`, `test_doesnt_accept_wrong_port`, `test_doesnt_accept_wrong_ip` and `test_closing`. Rebinding, per-message source addresses, configurable hop limits and peek are not exposed by the wrapper and are not added; the default hop limit 64 is checked in emitted packets.

## Validation

```sh
python3 scripts/references/build-netstack-reference.py --native-std
python3 scripts/references/fixtures.py write udp
python3 scripts/interop/live.py run connectivity --application udp --profile PROFILE --skip-build
```

The fixture generator drives `Benchmarks/RustReference/standalone/udp_reference.rs`, which uses the wrapper's commands and device polling, and writes `Tests/NetstackTests/Fixtures/UDPPackets.swift`. Saved ingress prefixes and deterministic mutations are replayed with sockets bound, including under ASan.

The connectivity mode runs a real UDP echo between a Swift socket and a Go peer across routed IPv4, routed IPv6, kernel NAT and forced DERP, including loss, fallback and address replacement. The Go peer drives unchanged gVisor IP/UDP code, at the revision Tailscale v1.104.1 selects, through the small project-owned packet adapter `ipdevice.go`, with real `ReadFrom`/`WriteTo` sockets on port 80 in both overlay families and no receive checksum offload. WireGuard's bundled `tun/netstack` adapter does not compile against that gVisor API (`pkt.IsNil()`). This is not a hosted `tailscaled` test or Apple/Android platform acceptance. `PROFILE` is `debug`, `release`, `asan` or `tsan`; the TSan profile also enables Go's race detector.

## Topics

### Sockets

- ``UDPSocket``
- ``UDPSocketSender``
- ``UDPDatagram``
- ``UDPEndpoint``
- ``UDPSocketHandle``
