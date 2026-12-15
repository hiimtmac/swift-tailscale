# Getting started with managed HTTPS

Serve HTTPS under a node's `ts.net` name with a certificate the service obtains and renews for you.

## Overview

Tailnet traffic is already encrypted by WireGuard, but browsers and HTTP clients only trust `https://` for a name when the server presents a certificate issued for that name by a trusted authority. Tailscale's control plane can prove to an ACME certificate authority such as Let's Encrypt that a node owns its MagicDNS name, `node.tailnet.ts.net`, by publishing a DNS TXT record on the node's behalf. ``ManagedCertificate`` drives that exchange natively from the embedded node, stores the private key and chain (in owner-only files by default, or in your own ``ManagedCertificateStorage``), renews before expiry and hands the current certificate to each new TLS connection.

One instance manages one exact name. Share it between the server adapters that listen under that name. The service never runs Go code or contacts an installed Tailscale daemon.

## Add the dependency

Select the `TailscaleHTTPS` library product. The Hummingbird, gRPC and Vapor adapter packages accept the same service. SwiftPM still resolves the certificate packages for every consumer of this package, but the core `Tailscale` product neither compiles nor links them.

## Prepare the tailnet

- Enable MagicDNS and **HTTPS Certificates** for the tailnet. Without the latter, the node's map lists no certificate domains and ``ManagedCertificate/run()`` throws ``ManagedHTTPSError/httpsDisabled``; without MagicDNS it throws ``ManagedHTTPSError/magicDNSDisabled``.
- Use the exact name control assigns this node, taken from the current map: `TailscaleNode.certificateDomains()` lists it, and ``ManagedCertificate/init(node:storageDirectory:directoryURL:logger:)`` waits for the map and picks the first, as Go's `tsnet` `ListenTLS` does. It changes when the tailnet name changes. One trailing dot is ignored. Wildcards, short names, custom domains and Funnel are not supported.
- A self-hosted control server must implement authenticated `POST /machine/set-dns`; advertising certificate domains alone is not enough.

Running the service accepts the authority's terms of service, as Go's client does. Issued names appear in public certificate transparency logs.

## Run the service

```swift
let certificate = try ManagedCertificate(
    node: node,
    hostname: "server.example.ts.net",
    storageDirectory: stateDirectory + "/https"
)
try await withThrowingDiscardingTaskGroup { tasks in
    tasks.addTask { try await certificate.run() }
    // Start listeners with `.managed(certificate)` here; each waits for the
    // first certificate before it listens.
}
```

``ManagedCertificate/init(node:hostname:storageDirectory:directoryURL:logger:)`` defaults to Let's Encrypt's production directory; pass another HTTPS ACME directory explicitly to use a different authority. Run ``ManagedCertificate/run()`` once, as a sibling of the node and the servers. Then supply the same instance to each adapter as ``TransportSecurity/managed(_:)``. Every server adapter takes one ``TransportSecurity`` value, `.plaintext`, `.managed(_:)` or `.custom(_:)`, whose custom case carries that framework's own TLS configuration, so a fixed TLS configuration and a managed certificate cannot both be chosen:

| Adapter | Argument |
| --- | --- |
| `TailscaleHummingbird` | `HTTPServerBuilder.tailscale(node:port:transportSecurity:…)` with `TransportSecurity<TLSConfiguration>` |
| `TailscaleGRPC` | `TailnetServerTransport(node:at:on:transportSecurity:)` with `TransportSecurity<NIOSSLContext>` |
| `TailscaleVapor` | `transportSecurity:` with `TransportSecurity<NIOHTTPServerConfiguration.TransportSecurity>` |

Each adapter waits for ``ManagedCertificate/ready()`` before it starts listening, so early connections are not refused; await it yourself only when other work depends on the first certificate.

## Serve other protocols over TLS

For a protocol without an adapter, accept tailnet connections yourself and wrap each in TLS with `TCPChannelBridge.withTLSConnection(stream:on:certificate:body:)`, the per-connection half of Go's `tsnet.Server.ListenTLS`. The body reads and writes plaintext through a `NIOAsyncChannel<ByteBuffer, ByteBuffer>`; each connection takes the certificate current at its handshake. No ALPN protocol is offered.

```swift
try await certificate.ready()
let bridge = TCPChannelBridge()
try await node.withTCPListener(at: endpoint) { listener in
    let acceptor = listener.acceptor
    try await withThrowingDiscardingTaskGroup { connections in
        // Serve up to eight connections at a time.
        for _ in 0..<8 {
            connections.addTask {
                while true {
                    do throws(SocketScopeError<any Error>) {
                        try await acceptor.withConnection { stream in
                            try await bridge.withTLSConnection(stream: stream, on: loop, certificate: certificate) {
                                channel in
                                try await channel.executeThenClose { inbound, outbound in
                                    for try await bytes in inbound { try await outbound.write(bytes) }
                                }
                            }
                        }
                    } catch .body(let failure) {
                        // A client's failed handshake or reset ends only its own
                        // connection; accept and cleanup failures end the listener.
                        logger.debug("TLS connection failed", metadata: ["error": "\(failure)"])
                    }
                }
            }
        }
    }
}
```

`TailscaleNIO`'s `TCPAcceptor.serveConnections(workers:onStarted:onConnectionFailure:onCleanupFailure:connection:)` runs the same bounded loop with callbacks for connection and cleanup failures.

To use your own certificates or require client certificates instead, build the pipeline in `TCPChannelBridge.withChannel(stream:on:setup:body:)` and install TLS with `TCPChannelBridge.addTLSServerHandlers(to:context:)` (or `addTLSClientHandlers(to:context:serverHostname:)` for a client) and your own `NIOSSLContext`. Those handlers keep the bridge's orderly TLS close; a bare `NIOSSLServerHandler` can report a peer's final close_notify as `uncleanShutdown`.

## Lifetime and failures

You own the service: cancel and join it during shutdown. It never stops the node or your event loops.

- Cancelling a ``ManagedCertificate/ready()`` waiter removes only that waiter.
- A failed initial acquisition makes `run()` throw and releases all waiters.
- After readiness, renewal failures are retried while the current certificate is still valid; ``ManagedCertificate/lastRenewalError`` reports the latest one and is cleared by the next success.
- An expired certificate is refused to new TLS connections.
- If control stops listing the name, or disables MagicDNS or HTTPS, `run()` throws and the certificate is withdrawn. If the node stops or fails, `run()` throws ``ManagedHTTPSError/stopped``.
- Between renewals the service rechecks the name against the node's network map at least hourly. Any other failure of that check, such as ``ManagedHTTPSError/controlUnavailable``, keeps the current certificate, is reported by ``ManagedCertificate/lastRenewalError`` and is retried at the next check; a successful check clears it.
- A rejected certificate fails with ``ManagedHTTPSError/invalidCertificate``. The service logs which check rejected it (chain encoding, private key, key match, trust, lifetime or TLS context) and the verifier's reason at `debug` level, never key material.
- When `run()` ends, adapters stop receiving a certificate for new connections. Established TLS connections keep their negotiated state.

## Storage

Give each service its own storage directory. Its parent must already exist and be protected against replacement by other users. The service creates the directory with mode `0700` and its files with mode `0600`, and refuses to use a directory or file that another user owns, that grants group or other access, or whose final component is a symbolic link. It does not repair permissions and does not coordinate between processes. Back the directory up as private-key material.

To keep the account key and certificate elsewhere, such as in the Keychain, pass your own ``ManagedCertificateStorage`` to ``ManagedCertificate/init(node:storage:directoryURL:logger:)``. A `storageDirectory:` initializer is the same as passing a ``ManagedCertificateDirectory``. See <doc:CustomCertificateStorage>.

## Platforms

The service runs on Linux and Apple platforms; elsewhere `run()` throws ``ManagedHTTPSError/unsupportedPlatform``. Linux verifies issued and cached chains against the system trust roots; Apple platforms use the system's trust evaluation. The built-in ``ManagedCertificateDirectory`` stores the private key as an owner-only file on every platform; supply a ``ManagedCertificateStorage`` for Keychain or other storage (<doc:CustomCertificateStorage>). Nothing modifies system trust, and there is no option to disable verification.

## See Also

- <doc:CertificateLifecycle>
