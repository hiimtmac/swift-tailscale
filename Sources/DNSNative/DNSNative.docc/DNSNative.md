# ``DNSNative``

DNS over TCP and DNS over HTTPS over a caller's byte stream.

## Overview

The caller opens a connection, wraps it as a ``DNSByteStream`` and keeps owning it; the node passes a tailnet TCP connection, so every exchange leaves through the tailnet. ``DNSOverTCP`` sends one RFC 7766 length-prefixed query. ``DoHExchange`` posts one RFC 8484 query as Go's `dohConn` does (`application/dns-message` both ways, status 200 required) over HTTP/1.1, with TLS for `https://` resolvers. Failures are ``DNSExchangeError``: the stream's own error, or a refused reply.

HTTP/1.1 and TLS use NIO's `HTTPRequestEncoder`, `HTTPResponseDecoder` and NIOSSL handlers in an in-memory `EmbeddedChannel`. An embedded channel may be used only on the thread that created it, while an async caller resumes on other threads after each suspension, so ``ConfinedPipeline`` runs every channel operation as a task on one event loop of the shared group and drains the embedded loop after each, because NIOSSL defers work there. Writes do not wait for completion (NIOSSL holds them until its handshake ends), and closing first delivers channel-inactive so NIOSSL does not wait for a `close_notify` reply that cannot arrive.

## Topics

- ``DNSByteStream``
- ``DNSExchangeError``
- ``DNSOverTCP``
- ``DoHExchange``
- ``ConfinedPipeline``
