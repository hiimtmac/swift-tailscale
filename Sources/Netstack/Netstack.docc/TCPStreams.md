# TCP streams and listeners

Open, accept, use and close TCP byte streams whose lifetimes follow structured scopes.

## Overview

A TCP connection is a reliable, ordered byte stream in each direction. Unlike UDP, it has no message boundaries: a send may be accepted only in part, and a receive returns however many bytes are ready. Each direction closes on its own. A *half-close* (FIN) means "I will send nothing more" while the other direction keeps working.

``UserspaceStack`` exposes two scoped entry points:

- ``UserspaceStack/withTCPConnection(from:to:body:)`` connects, waits for the handshake to finish and lends the established ``TCPStream`` to `body`. A handshake whose SYN retries run out throws `timedOut` (N14); one that ends in any other state than established throws `connectionReset`.
- ``UserspaceStack/withTCPListener(at:body:)`` keeps a listener open for the scope. ``TCPListener/withConnection(body:)`` waits for an established (or half-closed, see below) connection and lends its stream.

When a scope returns, throws or is cancelled, the stack releases the stream or listener and queues ordinary TCP closure; no cleanup task is detached. The runner keeps a released connection's protocol state until it reaches `CLOSED`, then frees its rings. Stopping the stack releases everything and wakes every waiter.

The `open…` variants (``UserspaceStack/openTCPListener(at:)``, ``UserspaceStack/openTCPConnection(from:to:)`` and ``UserspaceStack/openTCPConnection(fromAddress:to:)``) transfer ownership to a caller that must call `close()`; the public node facade uses them. The `fromAddress:` form picks a dynamic port in 49152–65535 that no live socket or listener uses on that address. It draws randomly, so ports stay unpredictable as in Rust, but it also checks for use: random draws alone let two connections share a 4-tuple, and one of them never completed.

## Sending and receiving

``TCPStream/send(_:)`` borrows a `Packet` and returns how many leading bytes were copied into the transmit ring. The caller keeps the rest and can call `packet.removeFirst(sent)` and retry. A full ring suspends the caller; an empty send returns 0 at once. Buffering locally promises nothing about remote receipt.

``TCPStream/receive(maximumLength:)`` returns an owned `Packet`, or `nil` after the peer's FIN once all buffered bytes have been read. A reset without FIN throws `invalidSocketState`, matching the wrapper, rather than looking like EOF. Each call returns one contiguous slice of the ring, so it can be shorter than `maximumLength` even when more bytes sit past the ring's wrap point. A `maximumLength` of zero waits while bytes are buffered; a negative one throws `zeroBuffer`.

``TCPStream/finishSending()`` queues FIN after the buffered output. Receiving still works; completion means the FIN is queued, not that the peer has it. When the peer's FIN arrives first, the stream enters `CLOSE_WAIT` and sending is still allowed.

``TCPStream/setNoDelay(_:)`` disables Nagle's small-segment coalescing for adapters and applications that need it; ordinary streams keep the reference default. Go's tsnet streams default to no-delay; adopting that default here cost 8.7% of relay send throughput, so it was measured and rejected.

## Capabilities for child tasks

A stream and a listener are `~Copyable`, so only their scope owns them. Joined child tasks get copyable capabilities instead:

- ``TCPStream/sender`` (``TCPStreamSender``) sends and half-closes;
- ``TCPStream/receiver`` (``TCPStreamReceiver``) receives;
- ``TCPListener/acceptor`` (``TCPAcceptor``) accepts, so several workers can wait on one listener.

Every capability validates the generation in its ``TCPHandle``. One kept past its owner's scope fails with `invalidSocket` and can never reach a socket that later reused the slot.

## Listening and accepting

The listener holds one socket in `LISTEN`. When a SYN arrives, that socket becomes the connection and a fresh listening socket replaces it, so listening is persistent. Connections wait in a pending queue until accepted:

- `SYN-RECEIVED` connections stay pending until the handshake finishes.
- `ESTABLISHED` connections are accepted in order.
- **`CLOSE_WAIT` connections are accepted too.** A peer can send a short request and FIN before the application calls accept. FIN closes only the peer's sending half, so the buffered bytes are still delivered before EOF and the application can still reply. Half-closed connections count against the same backlog.
- Any other state (a failed or reset handshake) is closed and dropped.

Closing a listener resets its queued connections, half-open or established, as gVisor and tailscale-rs do, and leaves streams that were already accepted alone.

## Exit-node forwarding

A Tailcat server can forward connections and UDP flows to destinations that are not its own, as gVisor's per-flow handlers do for Go Tailcat's `OnTCPForward` and `OnUDPForward`. It needs ``NetstackConfiguration/forwarding``, which only a Tailcat server sets; a tailnet node's address check rejects such packets before any of this runs.

- A catch-all TCP listener (``TCPCatchAllScope``) accepts SYNs that no listener or connection owns: `.forwarded` for destinations the stack does not own, or `.unlistened(address)` for ports of a local address without a listener (Go's `OnTCP` for every port). Its placeholder socket binds port 0, which no segment carries, so the listener loops skip it. On the lookup-miss path, which otherwise sends a reset, it opens a connection bound to the SYN's destination and queues it for accept; a full backlog resets. Forwarded connections are exempt from the reset that follows an address removal.
- A UDP flow acceptor turns the first datagram of each (client, destination) pair into a socket bound to the destination and connected to the client; that socket then receives only that client's datagrams, and its replies carry the destination as source.
- Tailscale Service addresses (``UserspaceStack/setAddresses(_:services:)``) are not interface addresses. A `.service(name, port:)` catch-all accepts that port on the addresses assigned to the named Service, and only such a listener or its connections take a segment to a Service address. Go's netstack (tailscale.com v1.106.3 `shouldProcessInbound`) intercepts only the Service ports it serves, so other TCP, other protocols and ordinary listeners' ports, even on the unspecified address, are dropped without a reset. A covered port resets a segment that has no connection, as an ordinary listener does. A connection whose Service address is withdrawn is reset like one whose interface address leaves.
- Forwarded TCP without a catch-all is reset, as gVisor's nil handler is; no ICMP error is sent from an address the stack does not own.

The added checks run only on packets a node would drop or reset, and after a UDP socket's port already matches; the node's netstack, dataplane and peer components keep their timings and allocations.

## Socket lifetime on the node

``NetstackConfiguration/nodeRuntime`` bounds what a hostile or vanished peer can hold. The default configuration applies the listener bounds (N11); its other bounds are `nil`, keeping smoltcp's behavior, and a test asserts those defaults:

| Bound | Default | Node value | Effect |
| --- | --- | --- | --- |
| Lazy listener rings | Off | On | A listening socket allocates its rings when a SYN arrives, instead of holding 128 KiB idle |
| ``NetstackConfiguration/tcpListenBacklog`` | 128 | 128 | A connection beyond the backlog is reset instead of queued |
| ``NetstackConfiguration/tcpSynACKRetries`` | 6 | 6 | An unanswered passive handshake is dropped after six retransmissions (about 123 s with smoltcp's 60 s RTO cap), freeing its backlog slot without an accept call |
| ``NetstackConfiguration/tcpOrphanRetries`` | `nil` | 8 | A released connection is dropped after eight consecutive retransmission timeouts or unanswered zero-window probes, like Linux `tcp_orphan_retries`; forward progress restores the budget |
| ``NetstackConfiguration/tcpRetransmissionRetries`` | `nil` | 15 | An owned connection fails with `timedOut` after 15 consecutive retransmission timeouts or unanswered zero-window probes (N14) |
| ``NetstackConfiguration/tcpConnectRetries`` | `nil` | 6 | A connection attempt fails with `timedOut` after six SYN retransmissions (N14) |
| ``NetstackConfiguration/tcpAcceptedKeepalive`` | `nil` | Go netstack | An accepted connection idle for two hours is probed nine times, 75 s apart, then fails with `timedOut` (N14) |
| ``NetstackConfiguration/tcpOrphanFinWait2Seconds`` | `nil` | 60 | A released connection waits at most 60 s in `FIN_WAIT_2`, like Linux `tcp_fin_timeout` |
| ``NetstackConfiguration/tcpTimeWaitSeconds`` | `nil` (10 s) | `nil` (10 s) | `TIME_WAIT` length; Tailcat's own stack selects 5 s, as Go Tailcat does (1c61fc2) |

Closing a bounded listener aborts its half-open handshakes, so they cannot linger as released `FIN_WAIT_1` sockets. `tcpOrphanFinWait2Seconds` is whole seconds rather than a `Duration?`: adding a `Duration?` field to ``NetstackConfiguration`` reproducibly crashed the Hummingbird bridge tests under Swift 6.4.1 TSan on Linux arm64 (SEGV in `swift_release`); debug, release and ASan passed. Change the type once that TSan run passes with `Duration?`.

## Ownership

Rust stores `tcp::Socket` values in a `SocketSet`, each with its rings, timers and assembler, and reaches them through a command channel; a stream's `Drop` sends a nonblocking close that can fail when the channel is full.

Swift keeps every connection inside the noncopyable ``StackInterface`` owned by the actor. Rings are `UniqueArray` storage and the out-of-order ranges are an `InlineArray`. Payloads are borrowed `Span`s only inside synchronous parse, assemble and encode calls; packet metadata is owned scalars. Closing at scope exit is an actor-local call, so it cannot fail for lack of channel capacity.

An asynchronous send borrows the caller's `Packet` across suspension; the caller stays the owner and only the accepted prefix is copied. A blocked operation registers a `SocketWaitCondition` (connect left its handshake, accept has a connection, send has space, receive has bytes or EOF, or the peer acknowledged the local FIN). The actor checks the condition before resuming the caller, and checking and registering happen on the actor with no suspension in between, so a notification cannot be lost. Invalid handles, errors and shutdown always wake. Rust instead retries blocked commands synchronously in its runner; the earlier Swift design that woke every waiter on every packet made unrelated accept workers spin and dominated CPU time.

Tailcat's send drain uses the same waiter. The connection records when its existing TCP close logic accepts an acknowledgment of the FIN. A reset or stack shutdown wakes the wait with an error. The caller's deadline cancels its waiter, and normal sending and closing continue on the stack actor.

## Toolchain constraints

Swift 6.4.1 imposes three test-side workarounds; none needs an unsafe lifetime override or a copyable stack:

- assertions on noncopyable expressions use scalar locals;
- indexed fixture packets, and the benchmark's indexed input array, are read through a packet-borrowing helper, because a directly projected span triggers a lifetime diagnostic;
- readiness tests evaluate a Boolean before `#expect`, because Swift Testing's generated function-call assertion requires a copyable receiver.

## Reference behavior

The stream and listener contract follows tailscale-rs v0.7.1 (`crates/net/overlay/ts_netstack_smoltcp/src/netsock/tcp`) with smoltcp 0.14.0, except N5, N6, N8, N11 and N14 below.

### N5 segment ownership

smoltcp 0.14.0 hands a segment to the first accepting socket in slot order. Slot reuse can put a listener's fresh placeholder below the `SYN-RECEIVED` socket it replaced, so a retransmitted SYN opened a second connection whose RST reset the first. Swift gives a connected socket bound to the segment's 4-tuple priority over any listener. With more than 16 sockets a per-flow hint caches the slot a full scan found; it is used only while that slot still accepts the segment and is dropped whenever a new socket takes the 4-tuple, so the result always equals the lowest-slot connected match.

### N6 orphan lifetime

smoltcp keeps a released `FIN_WAIT_1`/`LAST_ACK` socket retransmitting FIN forever, and a `FIN_WAIT_2` socket waiting forever, each holding both rings. The node applies the Linux orphan bounds in <doc:TCPStreams#Socket-lifetime-on-the-node>; the default configuration keeps smoltcp's orphan behavior. A related correction applies everywhere: an unscaled SYN window could let a peer address data beyond the receive ring and trap, so the accepted window is clamped to the ring. Conforming peers cannot observe the clamp.

`TCPSocketLifetimeTests` covers N5 and N6. N6 counts *consecutive* timeouts, as Linux does: forward progress restores the budget, N13's path-change resend spends none, and unanswered zero-window probes count against it, so a peer acknowledging probes with a zero window cannot hold a released connection. `TCPLivenessTests` covers these.

### N14 liveness bounds

Reference difference **N14**. smoltcp 0.14.0 and the tailscale-rs v0.7.1 wrapper put no limit on an application-owned connection: an established connection to a peer that vanished retransmits forever at the 60 s cap, a connection attempt retransmits its SYN forever, and an idle connection waits forever, because neither exposes keepalive or a user timeout (<doc:TCPProtocol>). `send` and `receive` then suspend indefinitely. A server's accept worker held by such a connection never returns, and the local proxy kept one of its 64 admission slots per vanished peer until restart.

The node configuration (and the browser session) bounds each case, using the reference stacks' own limits:

- **Data:** 15 consecutive retransmission timeouts, Linux `tcp_retries2`. With the node's 200 ms floor and 60 s cap that is about 7–8 minutes. Forward acknowledgment restores the budget, and N13's path-change resend spends none. Go's pinned gVisor (`0303b2605d5e`, `transport/tcp/snd.go`) has no such bound without a user timeout: there `MaxRetries` (15) limits only zero-window probes, so Swift is stricter than Go here.
- **Zero-window probes:** 15 unanswered, gVisor's `MaxRetries`; any acknowledgment restores the budget, as gVisor resets `unackZeroWindowProbes`.
- **Connection attempts:** six SYN retransmissions, gVisor's `DefaultSynRetries`, matching the passive bound N11 already applies.
- **Idle accepted connections:** Go's netstack enables keepalive on every connection it forwards (`wgengine/netstack/netstack.go`, `SetKeepAlive`) with gVisor's Linux-like defaults: two hours idle, then nine probes 75 s apart. Swift does the same for connections a listener accepts; outgoing connections send none, as in Go. A probe is the RFC 1122 §4.2.3.6 dataless ACK at SND.NXT − 1, sent only when nothing is queued or in flight, and any accepted segment re-arms the idle timer.

Exhausting a budget closes the connection silently, as the orphan bounds do; `send`, `receive` and a pending connect then fail with `timedOut` (`NodeError.timedOut` on the public node) instead of `invalidSocketState` or `connectionReset`. Bytes already received stay readable first. The default configuration keeps smoltcp's unlimited behavior, and a test asserts it. `TCPLivenessTests` covers each bound, progress restoring the owned and orphan budgets, free N13 resends, acknowledged and unanswered zero-window probes, and keepalive timing. The proxy's slot release follows from the tailnet receive failing: its download pump's error ends the transfer and closes the channel. That path is not exercised end to end, because the loopback node runs on a real clock and the bound takes minutes.

### N8 empty sends

An empty ``TCPStream/send(_:)`` returns 0 immediately instead of waiting, so a caller cannot suspend forever on a send that has nothing to accept. The Rust wrapper (`netcore/socket_impl/tcp/stream.rs`, checked at tailscale-rs v0.7.1) maps `send_slice` returning 0 to `WouldBlock`, so an empty send stays pending as if the ring were full. Only the zero-length case differs; a full ring still suspends. `TCPAsyncTests` asserts that an empty send returns 0.

### N11 default listener bounds

smoltcp has no SYN-ACK retry limit, and the Rust wrapper's listener (`netcore/socket_impl/tcp/listener.rs`) keeps unbounded `VecDeque` half-open and accept queues. Swift's default configuration kept that while only ``NetstackConfiguration/nodeRuntime`` set bounds, so a default listener grew by both rings (32 KiB at the 16 KiB default) for every SYN; default listeners do not defer rings, because lazy rings require ``NetstackConfiguration/tcpOutOfOrderRuns``. The browser session and the device interop harness use the default.

The default now uses the node's 128-connection backlog and six passive handshake retries. 128 is Linux's historical `SOMAXCONN`; Linux 5.4+ and gVisor's `gonet` allow 4,096, but both fall back to SYN cookies, so their half-open handshakes hold no buffers, while each entry here holds both rings (128 × 32 KiB is 4 MiB per default listener; 4,096 would be 128 MiB). Six retries is gVisor's `DefaultSynRetries` (`tcp/protocol.go`); with the 60 s RTO cap a handshake is abandoned after about 123 s. N3's reaping and listener-close aborts therefore run by default. Orphan bounds (N6) stay `nil` by default. Setting both values to `nil` keeps smoltcp's behavior; `TCPPreacceptEOFTests` and `TCPListenerMemoryTests` keep that reference arm, and `TCPListenerMemoryTests` asserts the default backlog and retries.

## Validation

`TCPListenerTests`, `TCPListenerMemoryTests`, `TCPPreacceptEOFTests`, `TCPHalfClosedAcceptTests`, `TCPAsyncTests`, `TCPOwnershipTests` and `EphemeralPortTests` cover the contract, including persistent listener replacement, stale generations, concurrent accept workers, half-close, cancellation and address loss. `wrong_ip_version::mismatched_ips_tcp` is ported with its original endpoints. The isolated TUN harness adds a Linux TCP peer that exchanges 8 KiB through 256-byte rings, then checks half-close and EOF:

```sh
python3 scripts/interop/interop-netstack-device.py --tcp --binary PROFILE_EXECUTABLE --output OUTPUT
```

## Topics

### Streams

- ``TCPStream``
- ``TCPStreamSender``
- ``TCPStreamReceiver``
- ``TCPEndpoint``
- ``TCPHandle``

### Listeners

- ``TCPListener``
- ``TCPAcceptor``
