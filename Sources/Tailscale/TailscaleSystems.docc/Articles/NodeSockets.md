# TCP and UDP sockets

Open scoped overlay sockets, share send and accept capabilities with child tasks, and understand what each operation promises.

## Overview

A node's sockets live in its userspace network stack, not in the operating system, so they are opened through the node and reach only tailnet addresses. Each socket is a unique owner that the node lends to an async closure and closes when the closure ends:

```swift
try await node.withTCPListener(at: SocketEndpoint(address: try await node.ipv4Address(), port: 8080)) { listener in
    try await listener.withConnection { stream in
        while let bytes = try await stream.receive() {
            try await stream.writeAll(bytes)
        }
        try await stream.finishSending()
    }
}
```

`withUDPSocket(at:body:)`, `withTCPListener(at:body:)` and `withTCPConnection(to:body:)` take a numeric `SocketEndpoint`. A hostname overload of `withTCPConnection` resolves through the node first; see <doc:ResolvingNames>. The calls wait for the node's first network map.

## Scoped ownership

`UDPSocket`, `TCPListener` and `TCPStream` are `~Copyable`, and the closure receives them `borrowing`, so a socket cannot be copied or returned from its scope. Release runs when the closure returns or throws, and completes even if the caller is cancelled. Nothing is closed from a `deinit` or a background task.

For concurrent work inside a scope, take a copyable capability:

| Capability | From | Use |
| --- | --- | --- |
| `UDPSocketSender` | `UDPSocket.sender` | Send from a child task while the owner receives |
| `TCPStreamSender`, `TCPStreamReceiver` | `TCPStream.sender`, `.receiver` | Send and receive in sibling tasks |
| `TCPAcceptor` | `TCPListener.acceptor` | Accept and serve connections in a task group |

A capability does not keep the socket open. After the owning scope ends, its operations throw `invalidSocket` or `stopped`, although empty TCP writes stay no-ops. Cancelling one socket operation cancels neither the node nor other clients.

Copy what you need out of a borrowed socket before starting an `async let` child. Capture `sender` and a copied `localEndpoint`, not an expression such as `socket.localEndpoint` inside the child's initializer, which captures the borrowed noncopyable socket itself. Swift 6.4.1 crashes during ownership checking on that expression.

## Scope errors

Swift's typed throws allows one error type, so every scope method throws `SocketScopeError<E>`, where `E` is your closure's own error type:

| Case | Meaning |
| --- | --- |
| `.operation(NodeError)` | Opening or closing the socket failed, or the closure succeeded but cleanup failed |
| `.body(E)` | Your closure threw; cleanup succeeded |
| `.bodyAndCleanup(body:cleanup:)` | Your closure threw and cleanup also failed; both are kept |

A nonthrowing closure infers `E` as `Never`. Annotate the closure's thrown type when inference would choose `any Error`. An awaited `async let` failure is erased to `any Error` by Swift 6.4.1, so a closure that uses `async let` cannot claim to throw only `NodeError`.

## UDP

- `send(_:to:)` accepts a whole datagram into the local stack. Success means local acceptance, not delivery.
- `receive(maximumLength:)` returns a `UDPDatagram` with the payload, the sender's endpoint and, if the datagram did not fit, `truncatedLength`, its original length. Zero-length datagrams are delivered.
- Closing the scope discards datagrams still waiting to be sent.

UDP is unreliable. If your protocol needs a reply, keep the socket open until the peer confirms it, and retry idempotent requests while a path is still being discovered.

## TCP

- `send(_:)` returns how many bytes were accepted into local buffering, which may be a prefix. `writeAll(_:)` repeats until all bytes are accepted.
- `receive(maximumLength:)` returns bytes, or `nil` at orderly end of stream; a reset throws `connectionReset`.
- `finishSending()` sends FIN after buffered data and keeps the receiving half open.
- An outgoing connection uses a random free local port in `49152...65535` and throws `unaddressable` if this node has no address in the destination's IP family.

A completed send cannot later throw for a background failure; such failures appear in node state or as errors from later operations. When a protocol needs an orderly exchange, finish it and call `finishSending()` before stopping the node: shutdown does not drain TCP buffers.

## Received bytes

Payloads are `[UInt8]` values that you can keep and share with ordinary value semantics. The stack builds each array directly from its receive ring, and returning it through the async layers does not copy it again; the ring still needs one copy out so it can reuse its storage. This is the same single copy the Rust reference makes with `Bytes::copy_from_slice`, not zero-copy delivery.

## Reference behavior

Socket operations follow the Rust `tailscale` crate's `udp_bind`, `tcp_listen` and `tcp_connect`, reviewed at tailscale-rs v0.7.1. Since the earlier `0d41a6ff` review, the Rust listener also accepts a connection whose peer half-closed it before accept, which Swift already did, and abandons netstack requests whose caller was cancelled. Rust's blocking methods and `Drop` cleanup become async methods and scoped ownership, with the same observable I/O and cleanup behavior. Its random dynamic local port range is kept.

Difference **NA1**: an empty TCP `send` returns zero immediately, like an empty `writeAll`. The reference's raw send command waits for progress, which an empty buffer never makes, so exposing it would suspend forever. The change is bounded to the public byte-stream API; the underlying stack keeps the reference's behavior, and the case is tested for both IP families.

## See Also

- <doc:HostingServices>
- <doc:NodeQueries>
- <doc:NodeShutdown>
