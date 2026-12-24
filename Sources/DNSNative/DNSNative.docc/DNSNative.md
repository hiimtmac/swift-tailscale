# ``DNSNative``

DNS over TCP and DNS over HTTPS over a caller's byte stream, and DNS over the host's own sockets.

## Overview

The caller opens a connection, wraps it as a ``DNSByteStream`` and keeps owning it; the node passes a tailnet TCP connection for a resolver the tailnet reaches and a ``HostDNSStream`` for one it does not. ``DNSOverTCP`` sends one RFC 7766 length-prefixed query. ``DoHExchange`` posts one RFC 8484 query as Go's `dohConn` does (`application/dns-message` both ways, status 200 required) over HTTP/1.1, with TLS for `https://` resolvers. Failures are ``DNSExchangeError``: the stream's own error, or a refused reply.

``HostDNS`` reaches a resolver outside the tailnet as Go's forwarder does through its system dialer: one UDP query from an ephemeral host socket, or a host TCP connection wrapped as ``HostDNSStream`` for DNS over TCP or HTTPS. ``HostDNS/firstAddress(of:)`` is the host-resolver fallback, through NIO's blocking `getaddrinfo` path on a worker thread of its own, which yields one address of either family. A blocked `getaddrinfo` cannot be interrupted, so a cancelled caller returns at once and the worker ends when the system call does; past 64 running lookups, new callers wait for theirs.

HTTP/1.1 and TLS use NIO's `HTTPRequestEncoder`, `HTTPResponseDecoder` and NIOSSL handlers in an in-memory `EmbeddedChannel`. An embedded channel may be used only on the thread that created it, while an async caller resumes on other threads after each suspension, so ``ConfinedPipeline`` runs every channel operation as a task on one event loop of the shared group and drains the embedded loop after each, because NIOSSL defers work there. Writes do not wait for completion (NIOSSL holds them until its handshake ends), and closing first delivers channel-inactive so NIOSSL does not wait for a `close_notify` reply that cannot arrive.

## Topics

- ``DNSByteStream``
- ``DNSExchangeError``
- ``DNSOverTCP``
- ``DoHExchange``
- ``ConfinedPipeline``
- ``HostDNS``
- ``HostDNSStream``
- ``HostDNSError``
