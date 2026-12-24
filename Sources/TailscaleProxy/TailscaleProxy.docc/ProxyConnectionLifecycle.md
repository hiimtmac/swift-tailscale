# Proxy connection lifecycle

How the proxy admits, times, forwards and tears down each client connection.

## Overview

``LocalProxy`` is a structured service. Either run method, ``LocalProxy/run(node:ipv6:port:logger:onListening:)`` on NIO's shared group or ``LocalProxy/run(node:on:ipv6:port:logger:onListening:)`` on a supplied one, owns the loopback listener and every accepted socket, and runs each connection as a child task. The caller owns the node and any supplied event-loop group; neither shutdown nor cancellation touches them, the shared group, another proxy, or a client's own connection pool.

A connection moves through three phases: the client handshake, the tailnet dial and forwarding. Each phase has its own bound, so a slow or hostile client cannot hold resources indefinitely, while an established tunnel has no idle expiry.

## Admission

An admission registry caps open sockets at `maximumConnections`, 64 by default. It counts sockets from the moment NIO accepts them, including those still queued between NIO's accept stream and a worker, not only active workers. A socket over the cap, or accepted after shutdown began, is closed immediately. A short synchronous `Mutex` protects only the registry; lifecycle and per-connection work use actors and child tasks. The listener's backlog equals the cap, and the listener reuses its address so a new instance can bind a port whose previous connections are in TIME_WAIT.

Shutdown and cancellation close admission, close the listener and every admitted socket, cancel the workers and wait for each socket's close to complete before `run` returns. Startup failures, such as a bind failure, wake every ``LocalProxy/endpoint`` waiter with that failure.

## Deadlines

Two deadlines come from ``LocalProxy/init(protocol:maximumConnections:handshakeTimeout:dialTimeout:)``:

| Deadline | Default | Bounds |
| --- | --- | --- |
| `handshakeTimeout` | 5 s | The client's authentication and request, from when a worker starts the connection |
| `dialTimeout` | 30 s | The node's name resolution and TCP establishment, from the end of the handshake |

Each step also checks the clock itself, so a handshake or dial that finishes at or after its deadline fails even if the timer has not run yet. Expiry closes the connection; the reason is logged at `debug`, not thrown. The dial needs its own budget: a first request from a newly enrolled node goes to a peer that may not yet know the node, and WireGuard then waits for its five-second handshake retry. A single five-second budget made such first requests fail about half the time.

Dialing uses `TailscaleNode.withTCPConnection(to:port:)`, which resolves names through the node and returns only after the TCP connection is established. If the dial fails, the client receives the protocol's failure reply before the socket closes.

## Forwarding

Reads use fixed 16 KiB buffers, one socket read per event-loop turn, and the async inbound stream buffers at most two messages. Upload and download each move one chunk at a time, and every socket write waits for NIO's write completion before the next chunk, so a client that stops reading stalls only its own download. Tailnet-side reads are at most 16 KiB.

Upload and download run as two child tasks of the connection:

- A clean EOF from the client half-closes the tailnet stream's sending side, and a clean EOF from the destination half-closes the client socket's output. The other direction keeps running until it also ends.
- A **read** failure in either direction ends that task with an error, which cancels and joins the other direction.
- A **write** failure toward either endpoint lets the opposite direction keep draining bytes that were already received, as Go's `net/socks5` does after its reset fix. A drain deadline equal to `handshakeTimeout`, measured on the same injected clock, bounds a survivor that stops reading. The initiating write error is reported after the drain and cleanup.

## Reference behavior

Forwarding follows Tailscale Go v1.104.2 `net/socks5`, the reference named in <doc:ProxyProtocols#Reference-behavior> under difference **PX1**. Go distinguishes a failed destination from a failed source with its `dstError` type; Swift's pump failure type plays the same role. The handshake, dial and drain deadlines are this proxy's own bounds and use an injectable clock in tests.
