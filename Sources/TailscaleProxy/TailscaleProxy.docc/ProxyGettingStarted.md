# Getting started with the local proxy

Run an authenticated loopback proxy beside an embedded node and point ordinary HTTP clients at it.

## Overview

Many clients cannot be given a custom TCP dialer, but almost all of them can use a proxy. ``LocalProxy`` listens on a loopback port of the host and forwards each authenticated client connection through an independently running `TailscaleNode`, which resolves the destination and opens the tailnet TCP connection. The client keeps its original URL, so HTTPS stays end-to-end between the client and the destination server.

Select the `TailscaleProxy` library product of this package. It needs no package trait and reuses the NIO and Logging dependencies; the core `Tailscale` product does not depend on it. Client adapters build on it: `TailscaleAsyncHTTPClient` configures AsyncHTTPClient and `TailscaleURLSession` configures Apple URLSession. Server frameworks accept connections on their own node through their adapters and do not use this proxy.

Each instance serves one protocol, ``ProxyProtocol/socks5`` or ``ProxyProtocol/httpConnect``. Create one instance per frontend; separately created instances can share one node.

## Enrollment and readiness

Each embedded node has its own tailnet identity. Load or create a `NodeIdentity`, pass it and an optional enrollment `authKey` to `TailscaleNode`, and run the node as a child task. Construction performs no network I/O. A sibling task awaits `authorization()`, which returns `.authorized`, `.machineApprovalRequired` or `.interactiveRequired(url:)`, or throws for a rejected key; keep the run task alive during interactive login or approval. Authorization is not the same as having an address and a ready network stack, but the node's address and socket APIs wait for that readiness themselves.

The default identity lives only in memory; persist it explicitly to keep the enrollment across launches. An enrollment key is not an HTTP credential. Tailnet policy decides which peers can reach a service, and devices running the official Tailscale client can reach it without this proxy. The proxy's generated username and password only control local access to the embedded node; service cookies, API tokens and HTTPS trust stay separate.

## Proxy lifetime

```swift
let proxy = LocalProxy(protocol: .httpConnect)
try await withThrowingDiscardingTaskGroup { tasks in
    tasks.addTask { try await proxy.run(node: node) }
    let endpoint = try await proxy.endpoint
    // Configure ordinary clients with this endpoint, make requests, then close
    // those clients using their usual lifetime APIs before stopping the proxy.
    await proxy.shutdown()
}
```

``LocalProxy/endpoint`` waits for the listener to bind and returns a ``ProxyEndpoint``: the bound loopback address and the protocol, carrying the generated credentials for the client adapters (the credentials themselves are public only as ``LocalProxy/credentials``). It rethrows a startup failure and supports any number of waiters, each independently cancellable. Its descriptions omit the credentials. The endpoint is a configuration snapshot; holding it does not keep the proxy running. Pass it to the client adapter:

| Client | Configuration |
| --- | --- |
| AsyncHTTPClient | `configuration.proxy = try .tailscale(endpoint)` |
| URLSession (Apple) | `try configuration.useTailscaleProxy(endpoint)` |

``LocalProxy/run(node:ipv6:port:logger:onListening:)`` runs on NIO's shared `MultiThreadedEventLoopGroup.singleton`, which the node's own sockets also use, so you own no event loops. The shared group is never shut down. To isolate the proxy or fix its thread count, pass a NIOPosix-compatible group to ``LocalProxy/run(node:on:ipv6:port:logger:onListening:)``; the listener uses NIO's `ServerBootstrap`. An application that sets `NIOSingletons.singletonsEnabledSuggestion = false` must pass a group, because the shared group then traps.

Either form lasts until cancellation or ``LocalProxy/shutdown()``. Shutdown closes admission and joins accepted connections; it never stops the node or the event loops. Instances are single-use: start a new instance, with new credentials and new client configuration, to restart. The lower-level `onListening` callback is part of the run scope that shutdown joins, so do not await `shutdown()` inside it.

Close clients first, then the proxy, then the node, and then any event loops you supplied once their other users have finished.

On iOS and other platforms that suspend applications, stop the proxy when the app moves to the background and start a new instance when it returns. The system can reclaim a suspended app's sockets, including the listener.

## Addresses, names and ports

The listener binds only `127.0.0.1`, or `::1` with `ipv6: true`, on an ephemeral port by default. The proxy port is unrelated to the destination's port, which comes from the client's URL. Authentication is mandatory and the credentials are generated per instance; treat them as a local connection capability and avoid logging or persisting them. There is no fixed-credential or unauthenticated mode.

Destination names resolve through the node: use a peer's full MagicDNS name, such as `https://hb.mytailnet.ts.net`, or a tailnet address. There is no fallback to host DNS or the host network, and no general HTTP forwarding. HTTP defaults to port 80 and HTTPS to 443; an explicit port selects another listener. An embedded listener on 80 or 443 runs in the userspace TCP stack and does not need host privileges for those ports.

## HTTPS

Joining a tailnet gives a node identity, encrypted connectivity and peer names. It does not issue a certificate or turn an HTTP listener into HTTPS. An `https://` MagicDNS URL needs a TLS listener with a certificate that the client trusts for that name, for example one maintained by `TailscaleHTTPS`'s `ManagedCertificate`, a caller-supplied TLS configuration, or the official client's separately configured Tailscale Serve. The embedded node does not run Serve. Plain HTTP between tailnet nodes still travels inside WireGuard encryption.

## See Also

- <doc:ProxyProtocols>
- <doc:ProxyConnectionLifecycle>
