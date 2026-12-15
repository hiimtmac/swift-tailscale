# Channel bridge design

How the bridge turns a borrowed TCP stream into a bounded NIO channel, and the rules each part of it keeps.

## Overview

SwiftNIO separates protocols from transports. A `Channel` owns a pipeline of handlers and forwards their reads, writes and closes to a `ChannelCore`, which normally drives an operating-system socket on an event loop. The bridge supplies its own channel and core that drive a userspace `TCPStream` instead. It opens no OS socket and does not use NIO's embedded test channel.

The two sides run differently. NIO handlers are synchronous callbacks on one event-loop thread; the stream is read and written with `async` calls from Swift tasks. The bridge connects them with two pumps, child tasks of ``TCPChannelBridge/withChannel(stream:on:configure:body:)``:

- the **read pump** receives up to `readChunkBytes` from the stream whenever the pipeline asks for a read, and delivers it on the event loop;
- the **write pump** takes flushed writes in order and copies them into the stream's send buffer;
- the **close watcher** waits for the peer's FIN or reset without receiving, then lets the read pump read through to EOF (see below).

All three are `async let` children, so they are cancelled and joined before `withChannel` returns to the stream's owner. They hold the stream's copyable sender and receiver capabilities, which do not own the socket and cannot reach a released connection. Swift 6.4.1 rejects capturing the borrowed stream owner itself in an `async let`, which is why the pumps take these capabilities.

## State and concurrency

NIO requires channel and core conformers to be classes; the bridge's channel is the protocol endpoint, not a second owner of the TCP connection. Its protocol state is held in a `NIOLoopBoundBox`, which checks at run time that it is only touched on the channel's event loop. Short `Mutex` sections publish the values NIO lets other threads query (`isActive`, `isWritable`, the first failure) and create the pipeline lazily. There is no unchecked sendability, no `unsafe` code and no unstructured task.

Activation happens on the event loop after setup: registration fires first, and a handler that closes the channel during registration prevents activation. `bind` and `connect` fail with `ChannelError.operationUnsupported`; the connection already exists. The bridge accepts three channel options, both synchronously (NIOSSL reads options that way) and asynchronously: `autoRead`, `allowRemoteHalfClosure` (default `true`) and `writeBufferWaterMark`, whose high mark may not exceed `pendingWriteBytes`. Other options fail with `operationUnsupported`.

## Loop-confined pump handoffs

Each pump waits for work through a `LoopHandoff`: one waiting continuation, one pending value and a stopped flag, stored in the channel state and changed only on the event loop. The read handoff carries a read permit; the write handoff carries the next write, a finish request or a stop. At most one of each is outstanding.

A pump registers its next wait inside the event-loop callback it performs anyway: the read pump while delivering the previous chunk, the write pump while completing the previous write. A handoff therefore adds no extra wakeup and needs no lock. Closing the channel stops both handoffs and drops an unconsumed write, so a connection whose setup failed cannot retain payload bytes. Cancelling a pump stops its handoff through the event loop, which orders the stop before or after any registration.

Two one-element `AsyncStream`s did this job originally. Their unspecialized runtime bookkeeping cost measurable server CPU under small pooled requests, so they were replaced. A lock-based `Synchronization.Mutex` handoff was not chosen: these handoffs are contended by design, and contended `Mutex` handoffs are not visible to ThreadSanitizer on Linux. Each wait allocates a checked continuation; storing an `UnsafeContinuation` would avoid that but needs project `unsafe` code.

## Buffering and backpressure

Reads copy directly from the core TCP receive ring into an owned `ByteBuffer`. After each delivery the bridge calls `pipeline.read()` from the tail when auto-read is on, so framework backpressure handlers can suppress the next read. With a 1,024-byte read limit, a raw NIO async channel that stops consuming at its ten-message watermark holds at most about 11 KiB, one read beyond the watermark.

Writes are queued in order with their promises and charged against both hard limits when they are written, not when flushed. A write fails, and closes the connection, when it would exceed `pendingWriteBytes` or `pendingWriteCount`. Writability uses hysteresis: it turns off at the high watermark (by default `min(65,536, pendingWriteBytes)`) and on again at the low watermark, half the high mark. A write promise completes after the core stack accepts all of its bytes. A paused remote reader therefore fills the core rings, suspends the write pump and, through writability, the framework.

Sending borrows each buffer's safe span for one synchronous ring operation; no span crosses a suspension. A compact buffer shares NIO's copy-on-write storage, so a caller that mutates its original afterwards does not change the queued bytes. A slice that would pin a much larger allocation is copied into compact storage first. Backing capacity held by pending writes is therefore at most twice the pending payload plus 64 bytes per write, excluding allocator bookkeeping.

### Write barriers

NIO async writers can queue a burst before the event loop publishes a writability change; a 1 MiB burst against the default 256 KiB `pendingWriteBytes` cap closed the connection. The hard cap stays a rejection boundary for producers that ignore backpressure, and the barrier lets cooperative producers pace themselves.

`flushAndWaitForWrites()` sends a bridge-specific outbound user event. The channel turns it into an empty write followed by a flush; the empty write is ordered after all earlier output and counts toward `pendingWriteCount`. Its promise completes once the write pump has drained everything before it. Other transports reject the event with `operationUnsupported`. Cancelling the enclosing bridge closes the channel and fails pending barriers.

### Write slicing

HTTP servers write a buffered body as one buffer and may close in the same event-loop turn as the last write, as an OS socket allows. `addWriteSlicing(to:closeDrainTimeout:)`, called during setup before protocol handlers are added, gives a bridged channel those semantics. It sets the high watermark one slice (`min(16.5 KiB, limit / 3)`, room for a full TLS record) below `pendingWriteBytes`, so a writable channel always has room for a slice and streamed bodies keep their backpressure. An internal handler next to the channel passes a write of at most one slice straight through when the channel is writable and nothing is held back, so streamed bodies cost no queueing. It passes larger writes on in slices while the channel is writable, sharing the caller's storage, and holds the rest back in order. A second handler holds a full close, for at most `closeDrainTimeout` (10 seconds by default), until held-back bytes have entered TCP through the write barrier. Writes and half-closes still held when the channel goes inactive, or that a protocol handler makes while it handles inactivity (TLS sends its alert then), fail by the time the handlers are removed, so no unresolved promise keeps a closed pipeline alive. The Hummingbird and Vapor adapters install both.

## Close, half-close and teardown

| Event | Bridge behavior |
| --- | --- |
| Stream EOF, half-closure allowed | Buffered bytes first, then `ChannelEvent.inputClosed` |
| Stream EOF, half-closure disallowed | Full close |
| `close(mode: .output)` | Flush pending writes, then `finishSending()`, then `ChannelEvent.outputClosed` |
| Both directions closed | Full close |
| Full close: `close(mode: .all)`, an error reaching the pipeline tail, or scope exit | Fail unflushed writes, fire inactive and unregistered, then remove all handlers on a later loop turn. Flushed writes stay with the write pump (see below) |
| Abort: transport failure, write-limit violation, failed setup | As a full close, but flushed writes fail too |

Like a NIO socket, the bridge notices the peer's FIN or reset even while NIO is not requesting reads, then reads through to EOF without waiting for demand. The close watcher waits on the netstack for that event. Without it, a pipeline that stops reading for good never sees EOF and the channel never closes. `NIOAsyncChannel` stops reading for good after a cancelled inbound iterator, which Hummingbird 2.29.0 can cause with an unread request body.

A full close follows a socket's: `close()` completes at once, and data already handed to TCP is still delivered, as RFC 9293's CLOSE requires. A socket channel hands flushed writes to the kernel during `flush`; here the write pump does that asynchronously and may still hold them when the channel closes. So the bridge treats them as TCP's: the pump keeps sending them while the bridge scope is open, and when the scope ends it hands the remaining bytes to the netstack's send ring as far as the ring has room, without waiting for the peer. Releasing the stream then sends the ring and FIN, under the node's orphan bounds, like a kernel closing a socket. A write that does not fit fails, as writes still queued in NIO do when a socket closes with a full send buffer; a partly accepted write fails but its prefix is sent, as after a partial socket write, and nothing after it is sent. No close waits on the peer, so a stalled peer cannot hold a connection's bridge scope or worker.

Without this, flushed bytes were lost whenever a close won the race with the pump: a request parser error that reached the pipeline tail while the pump held a streamed response head discarded the head, and NIOSSL's final `close_notify` could be dropped when the peer's FIN arrived first (NS1). `BridgeIOTests` covers each kind of close with the scope kept open and with the scope ending at once.

Removing handlers on a later turn lets the current pipeline call unwind and breaks the channel–pipeline reference cycle, including when setup fails before activation.

Scope exit is independent of protocol-level graceful shutdown: on return, failure or cancellation the bridge closes the channel core directly, and the write pump's final handoff does not wait. A TLS handler waiting for the peer's close alert cannot keep the pumps or the borrowed stream alive. Each pump finishes by enqueueing one more event-loop callback and waiting for it, even when already on the loop, so its final delivery or completion cannot be overtaken. A transport failure recorded by a pump never replaces an error thrown by `body`.

## TLS shutdown

NIOSSL flushes its final `close_notify` and requests full closure in the same event-loop turn. The close keeps that flushed alert like any other write, so it reaches TCP without a TLS-specific handler, and failed handshakes and shutdown timeouts close just as promptly. Without the synchronous `allowRemoteHalfClosure` option, NIOSSL would treat a peer's orderly write shutdown as a full shutdown and could close before HTTP sends its reply.

Adapters that terminate TLS install `TLSShutdownObserver` immediately above the TLS handler. Once the application requests a full close, it turns `allowRemoteHalfClosure` off, so NIOSSL completes its shutdown on the peer's `close_notify`; see NS1 below.

## Accept workers

Framework adapters accept connections through a package helper that runs a fixed number of accept loops, each serving one connection at a time, so the worker count is the connection limit. A failed connection is reported and the worker keeps accepting; a cleanup failure or an accept failure ends the listener, and the first worker failure cancels and joins the rest. An accepted stream and its listener keep separate lifetimes.

## Reference behavior

The Rust reference's Axum adapter hands its owned userspace stream to the framework's async I/O traits and reports the actual remote endpoint; its `no_run` example serves `GET /` with `Hello world!`. Swift preserves that behavior through a NIO channel because Swift server frameworks are built on NIO pipelines. The Rust adapter has no unit tests, so the bridge's tests are project-authored, not ports. There is no Rust NIO adapter and therefore no bridge-level Rust performance comparison. The bridge is an integration layer, not a wire-format difference; its one identified behavior is a NIOSSL correction, NS1.

### NS1 TLS close after a local shutdown

With remote half-closure allowed, NIOSSL 2.37.6 (`15e0b9e`, and `main` at `2a439af`) handles a received `close_notify` in `NIOSSLHandler.doDecodeData` by only firing `ChannelEvent.inputClosed` when its own shutdown has already started (the `.closing` state). It does not complete the shutdown, as its branch for half-closure disallowed does. It then waits for its shutdown timer (5 s by default) and, if the peer's TCP FIN arrives first, reports a ragged EOF (`NIOSSLError.uncleanShutdown`), although both sides sent `close_notify` as RFC 8446 section 6.1 requires. OS sockets show the same error: a NIO 2.105.0 server with half-closure allowed that closes first logs `uncleanShutdown` when its client replies `close_notify` and then closes. The bridge reached it once it began delivering the peer's EOF while reads are paused, and turns a pipeline error into a thrown `ChannelBridgeFailure`, so a request that succeeded would fail.

Swift choice: when the application requests a full close, `TLSShutdownObserver` sets the channel's `allowRemoteHalfClosure` to `false` before forwarding the close. Half-closure has no remaining use on a channel that is closing, and NIOSSL then takes its own completing branch: the peer's `close_notify` produces `shutdownCompleted`, and TCP closes promptly. A FIN without `close_notify` is still `uncleanShutdown`. Half-closes and closes that do not start from the application are unchanged. `TLSCloseTests` covers both cases with a one-hour NIOSSL shutdown timeout over bridged streams; the clean case fails without this correction.

Turning half-closure off also changes how the bridge handles the peer's EOF: it closes the channel. When the peer closed first, its FIN can arrive while NIOSSL's final `close_notify` is still in the write pump; the close keeps that alert and still sends it (see the close table above). Without that, the Hummingbird managed-certificate test failed intermittently in release on macOS and Linux.

Remove NS1 when the pinned NIOSSL release completes its shutdown on `close_notify` in `.closing` with half-closure allowed; `TLSCloseTests` must then pass without the observer's option change.
