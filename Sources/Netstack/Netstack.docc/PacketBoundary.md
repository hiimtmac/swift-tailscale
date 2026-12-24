# The packet boundary

Connect a userspace IP stack to the dataplane by exchanging owned batches of complete IP packets, and drive it inside the caller's structured task tree.

## Overview

The dataplane filters, routes and encrypts IP packets; it does not know about sockets. Applications use sockets; they do not see packets. A userspace stack sits between the two. It turns application bytes into IPv4/IPv6 packets and turns packets arriving from peers back into socket data, entirely inside the process, without a kernel TUN device.

Two package protocols define that seam:

- `PacketTransport`, in the `Transport` module, is the dataplane's view of any local packet endpoint. `send(_:)` delivers decrypted packets *into* the endpoint; `receive()` takes packets the endpoint *generated*. Packets are complete IPv4 or IPv6 datagrams, with no Ethernet header and no underlay address. The router keeps its own destination key; it is not stored in each packet.
- `NetStack` refines `PacketTransport` with interface addresses and a structured runner. ``UserspaceStack`` is the implementation. A packet endpoint that is not a stack, such as a future platform VPN adapter, can implement `PacketTransport` alone.

```text
application sockets ──▶ UserspaceStack ──receive()──▶ dataplane ──▶ peer
application sockets ◀── UserspaceStack ◀──send(_:)─── dataplane ◀── peer
```

Changing the stack's addresses configures its interface only; it does not install dataplane routes.

## Sending and receiving packets

`send(_:)` consumes a `UniqueArray<Packet>`:

- Packets are accepted in batch order. Success means the endpoint accepted them, not that a remote peer received anything. ``UserspaceStack`` discards packets beyond its ingress limit, as a full device queue would (N10).
- An empty batch is a no-op. An empty *packet* is still a packet and keeps its position; later wire validation decides what to do with it.
- A thrown error can follow partial acceptance. Never replay the whole batch automatically, because that can duplicate packets.
- Ownership transfers even when the call throws or is cancelled.

`receive()` returns an owned, nonempty batch and waits when nothing is ready. `nil` means permanent end of input, never temporary absence. Batch boundaries carry no meaning on the wire.

One task calls `receive()`; one ordered send loop may run at the same time. An implementation documents any further concurrency it supports. The packet pipe rejects a second overlapping receiver with `NetstackError.concurrentReceive`.

Each conformer names its own `Failure` type, so generic code keeps `throws(T.Failure)` instead of boxing errors as `any Error`. Cancellation must wake a suspended operation and is reported through `Failure`. Retry policy is left to the caller.

### Adapting per-packet errors

Rust's transport yields a `Result` for each packet. A Swift adapter for such a source must not turn one bad item into a whole-batch failure that discards packets already received. For a source sequence `[A, error E, B]` it returns `[A]`, throws `E` on the next call, then returns `[B]`. Each error stays a separate observable failure, and a closed source returns `nil` only after its pending items drain. No such adapter exists yet; the rule is part of the contract.

## Ownership

`Packet`, from the `Tunnel` module, owns a `UniqueArray<UInt8>` and a visible byte range; spare capacity in front is reserved for WireGuard framing. The type is `~Copyable`, so Swift rejects an accidental duplicate. A `consuming` parameter moves the owner into the callee, and a `borrowing` parameter lends it for the duration of a call. Ordinary `Array` requires copyable elements, so batches use `UniqueArray<Packet>`.

Reusing the dataplane's packet type means no second owner and no copy at the boundary. It does not by itself make the stack copy-free: device and socket code still choose their own storage.

`PacketTransport` is `Sendable` and `~Copyable`. Generic consumers write `T: PacketTransport & ~Copyable` and borrow `T`, so they can call an actor or a noncopyable owner directly, without an existential box. Packet bytes are inspected through a `Span<UInt8>` that lives only for a synchronous call; a span never crosses an `await` or sits in a queue. Standard `AsyncSequence` cannot vend noncopyable batches, which is why `receive()` is an explicit method.

## Addresses and the runner

`setAddresses(_:)` replaces the whole interface address list, including with an empty list, and returns once the runner has applied the update. Addresses are `BART.IPAddress` values. The stack stores them as host prefixes (`/32` or `/128`), up to ``NetstackConfiguration/addressCapacity``, then appends the IPv4 and IPv6 loopback addresses when ``NetstackConfiguration/loopback`` is set. Unicast and unspecified addresses are allowed; assigning a multicast or broadcast address violates a precondition, as it does in Rust. The capacity comes from the effective smoltcp feature graph, and Cargo feature unification gives the Rust tests a different limit from the runtime, so record limits from the effective graph rather than a manifest. When the list does not fit, the old list has already been cleared and the prefix that fits is kept before `NetstackError.bufferFull` is thrown. The update is not transactional, matching the reference. A cancelled caller's update may still be applied after the caller has gone, just as abandoning a Rust response channel does not retract the queued command.

``UserspaceStack/run(clock:)`` drives the stack inside the caller's task group. The generic `Clock<Duration>` supplies both the current time and sleeping, so tests use a manual clock and production uses a continuous one. Run it once; a second start throws `NetstackError.alreadyStarted`. While the runner is suspended, packet, address and socket operations keep entering the actor.

The runner loop:

1. applies queued address commands;
2. expires IPv4 reassembly datagrams past their deadline;
3. processes queued ingress packets, handing replies to the output queue in groups of up to 64 and yielding after each full group so control and cancellation can run;
4. drains UDP transmit rings and polls the TCP connections that may have something to send;
5. when nothing is pending, waits on a single wake stream, arming a timer child for the earliest TCP or fragment deadline.

A TCP connection that had nothing to send is marked quiet until its earliest timer: retransmission, keepalive, probe, zero-window probe, close or delayed ACK. Passes skip it until that moment, or until any change to the connection or its slot, or an address update, clears the mark. smoltcp's `poll` visits every socket on every pass, so 1,000 idle connections made each pass about 33 µs longer. The output is unchanged: a connection is skipped only while its own `poll` would return nothing, and `TCPQuietSocketTests` checks this by running a randomized workload against an identical pair of stacks that polls every socket, packet for packet.

The runner also uses the quiet socket's wake time as a lower bound on its next deadline. A timer can wake a socket even when it cannot send, so only the exact deadline can set the runner's timer. Once another socket has an earlier or equal deadline, the runner can skip checking that quiet socket. A quiet socket with no timers can always be skipped.

A released socket may still be completing its TCP close. The interface counts released slots until reuse. When the count is zero, it skips both the search for a reusable slot on insertion and the pass that frees closed sockets’ buffers.

Timer children live in one discarding task group for the life of the loop. A deadline that moves later reuses the pending timer, which wakes early and re-arms; an earlier deadline adds a new child. Every wake re-evaluates all deadlines, so a spurious one is harmless. No unstructured or detached task is created.

Cancelling the runner closes command submission and packet ingress, finishes pending address commands with `NetstackError.closed`, releases every socket and wakes all waiters. Output already accepted drains before `receive()` reports `nil`.

Packet ingress beyond ``NetstackConfiguration/inputPacketLimit`` (1,024 queued packets) is dropped and counted in ``UserspaceStack/droppedIngressPackets``; `send(_:)` never suspends. The runner waits while ``NetstackConfiguration/outputPacketHighWater`` (512) packets are undelivered, then queues its whole next batch (N10). Address commands suspend at ``NetstackConfiguration/commandCapacity`` (32; `nil` is unbounded, `0` hands off only to a waiting runner).

## Configuration

``NetstackConfiguration`` keeps the reference defaults from `ts_netstack_smoltcp::netcore::Config`, except the N10 and N11 bounds:

| Setting | Default |
| --- | --- |
| Command capacity | 32 |
| MTU | 1,280 bytes; at least 28 |
| Loopback addresses | Off |
| Interface addresses | 2 (the Rust test feature selects 4) |
| UDP buffer bytes / messages | 4,096 / 32 |
| TCP ring bytes | 16,384 |
| Raw buffer bytes / messages | 4,096 / 32 |
| Ingress queue | 1,024 packets; later packets dropped and counted (N10) |
| Output high-water | 512 undelivered packets (N10) |
| TCP listen backlog | 128 connections (N11) |
| Passive SYN-ACK retransmissions | 6 (N11) |

``NetstackConfiguration/nodeRuntime`` is the node's configuration: 64 KiB TCP rings, a transmit ring that grows to 1 MiB and a direct-path receive ring that grows to 512 KiB, plus the loss-recovery and listener bounds described in <doc:TCPCongestionControl#Node-loss-recovery> and <doc:TCPStreams#Socket-lifetime-on-the-node>. Every option set to `nil` keeps the reference behavior.

## The packet pipe

``PacketPipe`` is an ordered in-memory link between two `PacketTransport` endpoints, the Swift counterpart of the reference's `Pipe` and `WakingPipe`. Each direction is a `PacketPipeQueue` actor holding a `UniqueArray<Packet>`:

- `unbounded()` accepts immediately; `bounded(_:)` suspends a sender when full; capacity zero hands a packet over only to a waiting receiver.
- Moving a batch into an empty unbounded queue reuses the batch's storage.
- Cancellation keeps the prefix of a batch that was already accepted.
- `AsyncStream<Void>` carries wakeups only. The actor keeps the noncopyable packets, so a cancelled iterator can never strand one.
- `close()` finishes both directions; receivers drain accepted packets before seeing `nil`.

The pipe never truncates, copies or drops packets and does not enforce an MTU; the interface owns IP fragmentation.

## Reference behavior

The contract follows tailscale-rs v0.7.1. Its transport and runtime-bridge files are unchanged from `b44db0da2dc2cc4becd58d1337e81267cf426e17`, and the netstack wrapper changed only in listener acceptance (#475) and request cancellation (9f7cec0), neither of which affects this table:

| Rust | Swift |
| --- | --- |
| `ts_transport::OverlayTransport` | `PacketTransport` |
| `ts_netstack_smoltcp::Netstack<D>` and `run` | ``UserspaceStack`` and ``UserspaceStack/run(clock:)`` |
| `NetstackControl` | `setAddresses(_:)` |
| `WakingPipe` | ``PacketPipe`` |
| `ts_runtime::NetstackActor` | The node's joined child tasks around ``UserspaceStack`` |
| `CreateSocket` | ``UserspaceStack/withUDPSocket(at:body:)`` and the TCP scopes in <doc:TCPStreams> |

Rust's runtime bridges channels to a `WakingPipe` rather than implementing `OverlayTransport` on its stack, and copies packets with `to_vec()` at that bridge. Swift's `NetStack` refines `PacketTransport` so one owner exposes both packet endpoint and control; the actor still delegates to a separate synchronous interface value. Rust's socket objects send a close command from `Drop`, which can fail when the command channel is full; Swift closes sockets when their structured scope ends instead (see <doc:TCPStreams>).

### N10 bounded stack queues

tailscale-rs v0.7.1 joins the netstack to its runtime through unbounded pipes (`ts_netstack_smoltcp/src/lib.rs`, `WakingPipe::unbounded()`), so a peer that out-produces the runner, or a stalled output consumer, grows memory without limit; every input can also produce an ICMP, RST or ACK reply. Go injects inbound packets synchronously behind wireguard-go's 1,024-packet queues (`device/queueconstants_default.go`) and gives each netstack link queue 512 entries, dropping and counting in `queueFullDropped` rather than waiting, because draining the queue can depend on the same goroutine (`wgengine/netstack/link_endpoint.go`).

Swift drops ingress at the tail once 1,024 packets are queued, keeping the earliest, and counts the drops. `send(_:)` never suspends: the node, Tailcat and browser forwarding loops deliver loopback output back into `send(_:)`, so if both directions could wait, the runner (waiting for output space) and the forwarding loop (waiting for ingress space) could wait on each other. Output instead applies backpressure: the runner waits while 512 packets are undelivered, then queues its whole batch. This cannot deadlock because no output consumer waits on the runner; consumers call the non-suspending `send(_:)` and network sends. Unlike Go, a TCP segment the stack has already accounted for is never dropped, which would cause self-inflicted retransmissions; loss moves to ingress, where TCP recovers it. Whole-batch admission keeps the moved-storage fast path that a per-packet capacity would lose. The bounds are therefore 2 × 1,024 ingress packets (one queue waiting, one batch taken by the runner) and 512 output packets plus one batch, which is at most 64 input-derived replies or one TCP poll that the rings bound. While it waits, the runner applies no address commands or timers; they resume once the consumer drains. Setting either value to `nil` keeps the reference's unbounded pipe. The node reports `droppedIngressPackets` as `NodeStatistics.droppedInboundPackets`, totalled across runtime restarts.

`UserspaceStackTests` covers drop-tail order and counting across batch shapes and a runner that waits at the high-water mark without losing a reply; `PacketPipeTests` covers batch admission.

## Validation

`Tests/NetstackTests/ProtocolTests.swift` exercises generic calls through an actor and a noncopyable owner, ordered ownership transfer, typed error propagation with packets on both sides, EOF, address replacement, clock injection and cancellation of a structured child. `PacketPipeTests`, `InterfaceConfigurationTests` and `UserspaceStackTests` cover the pipe, the address rules and the runner lifecycle. These are compiler and API feasibility probes; they do not by themselves verify a device's queues, MTU or socket state machines, which the later articles' reference tests cover.

Byte assertions take a test-only owned snapshot inside a synchronous `borrowing Packet` helper. Swift 6.4.1 rejects direct chained span inspection of an asynchronously returned batch with a lifetime-escape diagnostic; the helper avoids it without a lifetime override or a production copy.

Run them with the normal suite:

```sh
python3 scripts/validation-swift.py test --no-parallel --filter NetstackTests
```

## Topics

### Stack

- ``UserspaceStack``
- ``NetstackConfiguration``
- ``NetstackError``

### Links

- ``PacketPipe``
