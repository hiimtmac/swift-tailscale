# Getting started with the NIO bridge

Serve or consume a SwiftNIO protocol over an accepted or connected tailnet TCP stream.

## Overview

A `TailscaleNode` carries TCP in a userspace stack, so a tailnet connection is a `TCPStream` rather than an operating-system socket. SwiftNIO frameworks expect a `Channel`: a pipeline of protocol handlers fed by a transport. ``TCPChannelBridge`` is that transport. It wraps one stream in a NIO channel for the duration of a scope, so an HTTP or HTTP/2 pipeline runs unchanged on top of tailnet TCP. For TLS with your own `NIOSSLContext`, install the handlers with `TailscaleHTTPS`'s `TCPChannelBridge.addTLSServerHandlers(to:context:)` or `addTLSClientHandlers(to:context:serverHostname:)` rather than a bare `NIOSSLHandler`, so a peer's final close_notify is not reported as an unclean shutdown (<doc:ChannelBridge#NS1-TLS-close-after-a-local-shutdown>).

Select the `TailscaleNIO` library product of this package. It needs no package trait and adds no dependency beyond the NIO and Collections packages the core already uses. Framework adapters such as `TailscaleHummingbird` and `TailscaleGRPC` build on it; use this product directly when you integrate another NIO protocol.

## Run one connection

You own the running node, the listener or dialer, the event loop and how many connections you admit. Obtain a stream from the node, then hand it to the bridge together with a pipeline setup and an async body:

```swift
let bridge = TCPChannelBridge()
try await bridge.withChannel(
    stream: stream,
    on: eventLoop,
    setup: { channel in http.setup(channel: channel, logger: logger) },
    body: { connection in await http.handle(value: connection, logger: logger) }
)
```

The bridge installs your pipeline before the channel becomes active and before any byte is delivered. Choose the setup form that matches your framework:

- ``TCPChannelBridge/withChannel(stream:on:setup:body:)`` takes a NIO initializer that returns an `EventLoopFuture`; it runs on the event loop.
- ``TCPChannelBridge/withChannel(stream:on:configure:body:)`` takes an async factory, such as gRPC's wrapped channel. Schedule any event-loop-only work yourself; no input arrives until it returns.

Both pass the configured value to `body`. The stream stays borrowed for the whole call, so the channel can never outlive its TCP owner.

## Shut down in the right order

Finish graceful protocol shutdown inside `body`, using the protocol's ordinary async scope such as `NIOAsyncChannel.executeThenClose`. When `body` returns, throws or is cancelled, the bridge aborts any remaining I/O and joins its read and write pumps, even if a TLS handler is still waiting for the peer. A channel retained after the scope stays closed and cannot reopen or retain the TCP connection. Closing the bridge never stops the node or the event loop.

Failures arrive as ``ChannelBridgeFailure``, which names the owner that failed and keeps the original error:

| Case | Meaning |
| --- | --- |
| ``ChannelBridgeFailure/configuration(_:)`` | Address conversion or your setup failed before activation |
| ``ChannelBridgeFailure/application(_:)`` | `body` threw; this wins over any later transport failure |
| ``ChannelBridgeFailure/transport(_:)`` | The TCP stream or a pipeline error closed the channel |
| ``ChannelBridgeFailure/cancelled`` | The task was cancelled during setup, or while `body` ran and `body` still returned; a `body` that throws on cancellation reports ``ChannelBridgeFailure/application(_:)``, so check `Task.isCancelled` |

Cancellation is decided when `body` returns. If `body` already produced a result, a cancellation that arrives only while the bridge joins its pumps does not discard that result. Service groups that stop siblings as soon as one server returns reach that window routinely; before this rule, a gRPC graceful-shutdown test failed intermittently.

## Limits and backpressure

``TCPChannelBridge/Limits`` bounds the transport, not the whole process:

| Limit | Default | Effect |
| --- | --- | --- |
| `readChunkBytes` | 16,384 | Largest single read delivered to the pipeline |
| `pendingWriteBytes` | 262,144 | Queued plus in-flight output bytes |
| `pendingWriteCount` | 256 | Queued plus in-flight writes, including empty writes |

Reads follow the pipeline's own demand, so a framework backpressure handler can stop them. Writes report NIO writability and complete their promises once the core TCP stack has accepted every byte; that is not a remote acknowledgement. A write beyond a hard limit fails and closes that connection with ``BridgeError/writeLimitExceeded``. Outbound values other than `ByteBuffer`, including file regions, fail with ``BridgeError/unsupportedOutboundType``.

An async NIO writer can enqueue a burst before it sees a writability change. After each bounded chunk, call `try await channel.flushAndWaitForWrites()` to wait until earlier output has entered the core TCP buffers. A hard cap alone cannot make an arbitrary producer suspend. The Hummingbird adapter does this for every response body.

Framework parsers, decoded-message queues, application bodies, NIO's executor queue and the core TCP rings all have their own storage and limits.

## Half-close and addresses

End of input delivers every buffered byte first, then `ChannelEvent.inputClosed`; remote half-closure is allowed by default. Closing the output flushes preceding writes and then sends FIN, so a half-closed client can still receive the whole response. The channel's local and remote addresses are the stream's tailnet endpoints. Identify peers from those addresses, never from forwarded HTTP headers: `TailscaleNode.whoIs(_:)` accepts a channel's `SocketAddress` and returns the device, its owner and its granted capabilities from the current network map. The answer is not permanent authorization; look it up for each connection or request.

## See Also

- <doc:ChannelBridge>
