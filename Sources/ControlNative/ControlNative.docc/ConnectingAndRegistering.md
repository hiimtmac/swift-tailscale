# Connecting and registering

Open a verified, Noise-encrypted HTTP/2 connection to the control server and register a machine on it.

## Overview

A node joins a tailnet by *registering*: it tells the control server its node key and, if it has one, an auth key, and the server answers whether the machine is authorized. The request travels over the TS2021 connection, which needs several layers set up in order: the server's Noise public key fetched over HTTPS, an HTTP/1.1 upgrade that carries the Noise handshake, the encrypted record layer (<doc:/documentation/Noise/ControlNoiseTransport>), and HTTP/2 on top so that registration, map polling and updates share one socket.

`ControlConnection.open` builds that stack once; registration (`ControlRegistration.register(to:configuration:machineKey:...)`), standalone map polling and the lifecycle all use it. NIO supplies sockets and TLS, and swift-nio-http2 (pinned exactly to 1.46.0 in `Package.swift`) supplies HTTP/2 framing, header compression, streams and flow control directly above the decrypted byte stream; no separate HTTP client or connection pool is involved.

## Setting up a connection

1. **Fetch the server key.** `GET <base path>/key?v=130` on the configured control URL, with its scheme, port and authority as `Host`: `https://host` fetches `https://host/key`, `http://localhost:8080/tailscale` fetches `http://localhost:8080/tailscale/key`. A plain-`http` control server, such as a local Headscale, therefore works. An `https` URL is verified; there is no certificate bypass. The JSON `publicKey` field is matched with Go's case folding and the last duplicate wins. The body may be at most 64 KiB.
2. **Upgrade.** Connect to the control endpoint, with TLS when the URL is `https`, and send `POST /ts2021` with `Upgrade: tailscale-control-protocol`, `Connection: Upgrade` and the 101-byte Noise initiation as a 136-character Base64 `X-Tailscale-Handshake` header (`ControlHandshakeHeader`, a fixed-size encoder rather than a general Base64 codec). Informational 1xx responses are skipped. The reply must be `101` with exactly that `Upgrade` value; a body is invalid.
3. **Finish Noise.** A small handler collects the 51-byte response, rejects a bad header as soon as three bytes arrive, then turns off socket reads. Bytes already in flight are kept, up to 1 MiB, so records coalesced with the response are not lost. The caller completes the handshake with its borrowed machine key.
4. **Install records and HTTP/2.** The resulting session moves to the event loop, which builds the two record codecs inside `ControlNoiseHandler`, configures an HTTP/2 client with server push disabled, replays the held bytes and resumes reading.
5. **Strip the early payload.** The server may send one *early payload* before its first HTTP/2 frame, inside the encrypted stream: the bytes `ff ff ff 54 53`, a big-endian UInt32 length of at most 10 MiB, and that much JSON (`tailcfg.EarlyNoise`). The handler waits for the nine-byte prefix and the complete body, validates the JSON, and removes it. Without the magic, every byte goes to HTTP/2 unchanged. The optional `nodeKeyChallenge` must be a valid challenge key or `null`; unknown fields are ignored. The key is not otherwise used. Ending the stream before the payload decision is an error.

The request carries the project's capability version (152, <doc:/documentation/Control/CapabilityVersions>), the caller's node and network-lock public keys, the optional auth key or followup URL, an explicit hostname (empty when none is given) and the client identifier; `Ephemeral` defaults to `false`. Registration then posts JSON to `machine/register`, resolved relative to the control URL so deployments under a path prefix work, with the node public key in `Ts-Lb`. The response may be at most 1 MiB and is decoded and validated by `ControlRegistration.validate(response:)`; see <doc:AuthorizationOutcomes>.

Any malformed record, truncated stream or failed authentication clears both ciphers and closes the channel. Errors are the typed `RegistrationError` cases, such as `machineNotAuthorized(authURL:)`; auth keys and response bodies are never logged.

## Addresses and TLS identity

`register` takes an already resolved `SocketAddress`; resolving names, racing addresses and dial plans belong to the lifecycle, so no hidden timers bypass the injected clock. The URL still decides TLS identity, the HTTP authority and the request paths:

- A DNS name is sent as SNI and verified as the certificate hostname.
- An IP-literal URL sends no SNI, and NIOSSL verifies the certificate's IP subject alternative name against the remote address. The supplied address must therefore equal the URL's IP, or the call fails with `invalidURL`.
- The supplied address must use the URL's port. The authority omits an explicit default port, as Rust's `url` crate does.

TLS requires version 1.2 or later and keeps NIOSSL's default key exchange groups: the hybrid post-quantum X25519MLKEM768 first, then X25519, P-256 and P-384, with key shares for the first two. The hosted control plane and Headscale both choose X25519MLKEM768 under TLS 1.3, so the Noise session, whose own key exchange is classical X25519, runs inside a post-quantum outer layer. Go v1.106.5 makes the same choice deliberately: its first dial offers only hybrid groups, P-384 and P-521, and then falls back to plain HTTP and default HTTPS. Swift makes one HTTPS attempt for an `https` URL and accepts a server that only offers classical groups.

## Deadlines and cancellation

One absolute deadline from an injected `Clock<Duration>` covers key discovery, upgrade, handshake and the registration request. Each stage runs in a structured task group against the remaining time, and expiry closes the connection. NIO's own connect timeout is effectively disabled and TLS shutdown uses zero delay, so the Swift clock is the only meaningful timer; tests drive it manually.

`ControlConnectionAttempt` coordinates cancellation between the caller, the deadline and the event loop. It records every channel NIO creates for the attempt, because DNS can produce overlapping candidates and can finish after the caller has been cancelled: a channel registered after cancellation is closed at once. The connect future is awaited with `getAbandoningOnCancel()`, so the caller returns promptly instead of waiting for DNS. The HTTP upgrade handler sends its request whether it is installed before or after the channel becomes active, and guards against sending it twice. Only the winning channel gets an async reader and writer. A short `Mutex` guards the flag and channel list; channels are closed after the lock is released to avoid re-entering it. Cleanup observes the result of the close operation itself, because NIO's `closeFuture` never fails, reports real close failures to the owner's logger or `onCleanupError`, treats an already-closed channel as normal teardown, and never replaces the error that started the cleanup, including a cancellation that arrives during closure.

## Ownership

The caller's `MachinePrivateKey` is noncopyable and only *borrowed* (`machineKey: borrowing MachinePrivateKey`), so it is never copied into an event-loop closure and remains available for the next connection. The Noise session is `consuming`: it moves into a one-shot `Mutex<Session?>` that the event loop empties exactly once to build the directional codecs. The mutex coordinates that hand-off; it is never held across I/O. NIO handlers are classes because a pipeline needs reference identity, and their mutable state is confined to one event loop, so no unchecked `Sendable` conformance is needed. Framing and codecs borrow `Span` views of NIO `ByteBuffer`s; the early-payload parser returns an integer length rather than a stored borrowed view.

`ControlHandshakeHeader` converts a 101-byte `InlineArray` into a 136-byte `InlineArray` of Base64 and validates it as ASCII before building the header `String`. Its input is a small owned value because Swift 6.4 rejected capturing a borrowed parameter in the `InlineArray` initializer closure. Tests compare the result with Foundation's standard Base64 output.

## Reference behavior

The connection follows Rust `ts_control/src/client/connect.rs` and `register.rs` (tailscale-rs v0.7.1) for the request and the authorized or interactive outcome. Where it differs from Go (tailscale v1.90.0), Swift follows Go:

| ID | Boundary | Rust | Go and Swift |
| --- | --- | --- | --- |
| CR1 | Early payload | Peeks five bytes, allows 1 KiB, discards the JSON | Nine-byte prefix, 10 MiB limit, complete body, decoded `EarlyNoise` (`control/ts2021/conn.go`) |
| CR2 | HTTP upgrade | Shared helper sends a fixed controlplane `Host` and accepts any `101` | Configured authority; exact `Upgrade` protocol required (`control/controlhttp/client.go`) |
| CR3 | Response bodies | Collects the whole body | 64 KiB key discovery, 1 MiB registration, enforced while reading (`control/controlclient/direct.go`) |
| CR5 | Key, registration and map URLs | Key: always `https://host/key`, dropping a default port and any base path, so plain-`http` servers fail. Registration and map: RFC relative references, which drop a base path without a trailing slash | Configured URL plus `/key`, `/machine/register` or `/machine/map`, keeping scheme, port and base path (`direct.go`, tailscale.com v1.104.7) |
| CR6 | Requested tags | `Config.tags` is never read; `Hostinfo.RequestTags` stays empty | `NodeConfiguration.tags` sent as `Hostinfo.RequestTags` in registration and map requests, omitted when empty (`ipn/ipnlocal`, tailscale.com v1.104.5) |
| CT3 | `/key` response fields | Derived serde struct: exact `publicKey` and `legacyPublicKey`, both required, duplicates rejected | `publicKey` matched with Go's case folding, the last duplicate winning; Swift ignores other fields |

CR5 covers registration and map paths too: `https://host/base` sends `/base/machine/register`, where the relative resolution sent `/machine/register`. Trailing slashes on the base are trimmed, where Go's concatenation would send `//machine/register`. The upgrade (`/ts2021`) and `/machine/set-dns` stay absolute, as in Go. The `v` query carries the project's capability version, 130, the same as tailscale-rs v0.7.1, where Go v1.104.5 sends 148. Capability versions are cumulative claims: 131 through 148 announce behavior Swift does not implement, including control-to-node debug and LocalAPI proxy endpoints (138, 142, 146) and TSMP disco-key advertisement (144). Advertising a version means implementing everything up to it, so the version stays at 130 until those features exist; rate-limit handling (147) alone is not enough.

Under CR6, control applies requested tags only when the tailnet policy lets the node's owner (or its auth key) use them; otherwise it rejects the registration. A tagged auth key's own tags still apply. One Rust choice is kept on purpose: the client identifies itself as `swift-tailscale` or `swift-tailscale (<clientName>)` with IPN version `0.1.0` rather than claiming to be the Rust client.

The hostile-input rows come from source review and the tests below; the live Headscale probe exercises successful registration only. The question to the Rust maintainers, whether CR1 and CR2 should follow Go, has not been sent.

## Validation

`Tests/ControlTests/ControlEarlyPayloadTests.swift` keeps Rust's `challenge_present` and `challenge_absent` framing cases with their original inputs; the `"test"` challenge string is framing data that the production JSON validator correctly rejects as a key. Other suites cover byte-by-byte fragmentation of HTTP and Noise, informational responses, size and status errors, malformed challenge JSON, truncated EOF, deadline and cancellation cleanup, close-failure reporting and IP identity mismatch.

The first full AddressSanitizer run of these tests found 11,981 leaked bytes in 82 allocations after every assertion passed. The leaks were two `EmbeddedChannel`s in the malformed-input cases: NIO marks them inactive before deferred handler removal runs. The tests now call `finish(acceptAlreadyClosed: true)` to drain that cleanup, and the affected definitions pass ASan with leak detection enabled. No production change or sanitizer suppression was needed.

The six `ControlHTTPUpgradeTests` definitions are skipped under ThreadSanitizer on Linux Swift 6.4 and 6.4.1 because of a continuation-runtime report (Swift PR #93179); they still compile with instrumentation and run in every other configuration. Its reproducer and removal condition are listed in `docs/KNOWN-ISSUES.md`.

```sh
# Local Headscale in Docker; set SWIFT_TAILSCALE_INTEROP_SANITIZER=address or thread
# to instrument the Swift client.
scripts/interop/live.py run control-registration
```

The script pins the Headscale image digest and source revision in its header. It generates a disposable CA and certificate for localhost and loopback IPs, first requires failure with the default trust roots, then registers twice with one machine identity, by hostname and by IP URL, and inspects the server's state: one node, matching keys, hostname, the auth key's tag and a non-ephemeral key. Private keys, credentials and server state are deleted afterwards; public summaries stay under `.build/control-registration-interop.*`. A credential-gated check has also registered the native client with the hosted control plane using an auth key, then re-registered from the saved identity without it and received the same node identity and addresses.
