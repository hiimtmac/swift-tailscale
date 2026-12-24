# Connecting to a DERP server

Open a verified TLS connection to one relay address, switch it to DERP with an HTTP/1.1 upgrade, and lend the caller the resulting byte stream.

## Overview

A DERP server listens for HTTPS. The client connects with TLS, sends an ordinary HTTP request asking to *upgrade* the connection, and, once the server answers `101 Switching Protocols`, both sides stop speaking HTTP and exchange DERP frames (<doc:/documentation/DERP/DERPFraming>) over the same TLS stream.

``HTTPTransport/withConnection(to:serverName:trustRoots:clock:timeout:_:)`` performs that setup for one already-resolved socket address and runs the caller's closure with NIO's inbound byte stream and outbound writer. The socket is open only for the duration of the closure: it closes when the closure returns or throws. Choosing a region, resolving and racing addresses, and retrying are the caller's job.

SwiftNIO fits this boundary because it supplies TCP, verified TLS through NIOSSL, an HTTP/1 parser and access to the raw stream after the upgrade. Swift HTTP server packages address incoming requests and would not simplify an outgoing upgrade.

## Identity and TLS

The address and the server name are separate inputs. The connection goes to `address`; `serverName` is used for SNI, certificate verification and the HTTP `Host` header, so dialing a fixed IP still verifies the server's DNS name.

- Before connecting, the call requires a port from 1 to 65,535, a positive timeout, and a nonempty server name made only of ASCII letters, digits, `-` and `.`; anything else throws ``ConnectionError/invalidEndpoint``.
- The certificate chain and hostname are always verified. `trustRoots` defaults to the system roots; tests and local probes pass a private CA through NIOSSL's trust-root API. There is no insecure mode and no verification callback.
- ALPN offers only `http/1.1`; this transport cannot speak HTTP/2.
- On close, TLS sends `close_notify` without waiting for the peer's reply, so closing never starts a library-owned timer.

## The upgrade request

The request is exactly:

```
GET /derp HTTP/1.1
Host: <serverName>[:<port>]
Upgrade: DERP
Connection: Upgrade
```

The port is included in `Host` unless it is 443. A response with status 101 completes the upgrade; the response's `Upgrade` and `Connection` headers are not checked. Any other status, including an informational `1xx`, fails immediately with ``ConnectionError/httpStatus(_:)`` and closes the connection without reading a possibly large body. NIO parses the response and applies its default 80 KiB limits on the total and on individual headers.

After a 101 response, every remaining byte belongs to DERP, including bytes that arrived in the same read as the response and a final segment that races EOF. The internal `UpgradeResponseDecoder` delegates parsing to NIO unchanged and alters only what happens on removal: NIO's own upgrade removal would try to parse those bytes as another HTTP message when the response has no `Upgrade` header.

## Pipeline ordering

The internal `UpgradeHandler` stays on the channel's event loop. It owns the pipeline changes and cleanup for both upgrades; a small request type supplies each protocol's request head, response check and inbound handlers. `WebSocketUpgrade` adds the WebSocket frame handlers. `HTTPUpgrade` keeps the raw stream unframed and installs a read handler before the asynchronous consumer.

NIOSSL clears the indices of its plaintext buffer and reuses it for the next decrypt. If an asynchronous consumer still owns any part of that storage, SwiftNIO can copy the entire capacity on the next write. For raw DERP the handler copies only the readable bytes into a fresh buffer on the event loop. A slice alone would still share the backing allocation. This costs a copy even when the consumer would have finished before the next read. The client can still share storage among all frames decoded from that read.

Two ordering rules keep the first DERP bytes from being lost or stalled:

- Removing the decoder can be deferred until its current parse finishes, so the handler keeps forwarding raw bytes and delivers read-complete *after* that removal replays them.
- That read-complete starts downstream of TLS, because NIOSSL suppresses a read-complete when it produced no new plaintext itself.

`NIOLoopBound` carries the handler context into the future callback, which proves it is used only on its event loop without declaring the handler `Sendable`. ``HTTPTransport/configureHTTP(on:authority:upgrade:)`` installs the same pipeline on an existing channel; the fuzzer uses it with an in-memory channel.

## Deadlines and cancellation

A task group races setup against the injected `Clock<Duration>`. The deadline, ten seconds by default, covers TCP connect, the TLS handshake and the HTTP upgrade, and ends before the caller's closure runs; the DERP handshake and relay operations need deadlines of their own. NIO's mandatory connect timer is set to its maximum so that the injected clock is the only deadline, which keeps tests deterministic. Expiry throws ``ConnectionError/timedOut``.

The internal `ConnectionAttempt` coordinates cancellation between the Swift task and NIO's event loop with a `Mutex`. A channel registered after cancellation is refused; cancelling after registration fails the pipeline and closes the channel. NIO is never called while the lock is held, because closing can synchronously reenter handlers. This class is shared coordination during setup only; the DERP session itself remains uniquely owned.

Errors at this boundary are ``ConnectionError`` values; DERP authentication failures are reported separately by the client.

## Reference behavior

### D5: upgrade method and Host

Swift sends `GET` with the requested authority, including a nondefault port, because that is what Go's DERP client sends and Go is the wire authority. The difference can matter behind virtual hosts and proxies, even though a direct server accepts both.

- **Rust** (tailscale-rs v0.7.1, `crates/net/underlay/ts_derp/src/{dial,client}.rs` and `crates/utils/ts_http_util/src/lib.rs`): the shared upgrade helper sends `POST`, and its `Host` comes from a URL built from the connected socket address. The helper explains `POST` by Go's *control* protocol, which uses it.
- **Go** (tailscale v1.90.0, `derp/derphttp/derphttp_client.go`): `GET` with the requested host and port, and only the status is checked in the response.

Followed: Go, for the DERP upgrade request only. Like Go, Swift does not require matching `Upgrade` or `Connection` response headers.

## Validation

`HTTPUpgradeTests`, `UpgradeHandlerTests` (the setup and cleanup rules above, run for both upgrades), `HTTPTransportTests`, `TLSVerificationTests` and `HTTPUpgradeFuzzTests` in `Tests/DERPTests` cover every response split, DERP bytes coalesced with the response, bare and mismatched upgrade headers, malformed, truncated and oversized responses, status rejection, certificate trust and hostname mismatch, closure cleanup, and, with a manual clock, stalled TLS and HTTP peers, cancellation and timer cleanup. The fuzz harness feeds arbitrary bytes through the real NIO parser and upgrade pipeline and requires that EOF resolves every setup promise; the fuzz build instruments NIO's C HTTP parser as well. It does not reimplement HTTP grammar as an oracle. The harness must drain its in-memory channel with `finish(acceptAlreadyClosed: true)` and wait for `closeFuture`: an earlier version let `finish()` throw `alreadyClosed` before queued teardown ran, and ASan replay reported about 365 MB of leaked `EmbeddedChannel` state until the scope reached its memory cap. No corpus reduction or sanitizer suppression was used to fix it.

```sh
scripts/validation-swift.py test --no-parallel --filter DERPTests
scripts/fuzz-wire.sh --replay
scripts/interop/live.py run derp
```

The `derp` scenario connects to a stock Go `derper` over verified TLS; see <doc:DERPClient#Live-interop>. Setup is not a packet hot path, and no TLS connection-latency comparison with Rust is claimed.
