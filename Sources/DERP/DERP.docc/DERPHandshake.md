# The DERP client handshake

Prove possession of the node key to a relay server and authenticate the server's connection information.

## Overview

Before a DERP server relays a client's packets it must know which node public key the connection speaks for, and the client must know that the server's replies come from the server it greeted. Framing (<doc:DERPFraming>) only separates messages; this handshake authenticates them. Three frames are exchanged:

1. The server sends **ServerKey**: a magic string and its public key.
2. The client sends **ClientInfo**: its node public key and encrypted JSON describing its capabilities.
3. The server sends **ServerInfo**: encrypted JSON, which may be repeated later in the connection.

The two encrypted messages use a NaCl *box*: X25519 key agreement between one side's private key and the other's public key, then XSalsa20-Poly1305 authenticated encryption under a 24-byte nonce. The nonce only has to differ between messages under the same key pair; it is sent in the clear. A box that opens shows the sender held the private key for its claimed public key. The box itself is provided by `CryptoPrimitives` (<doc:/documentation/CryptoPrimitives/NaClBoxes>), and its key agreement by `Keys` (<doc:/documentation/Keys/KeyAgreement>). ChaCha20-Poly1305 is a different construction and is not compatible with it.

## Message layouts

| Frame | Body |
| --- | --- |
| ServerKey, `0x01` | 8-byte magic `DERP🔑` (`44 45 52 50 f0 9f 94 91`), 32-byte server public key, then any extension bytes, which are ignored. 40–1,024 bytes in total. |
| ClientInfo, `0x02` | 32-byte client node public key, 24-byte nonce, 16-byte Poly1305 tag, encrypted JSON |
| ServerInfo, `0x03` | 24-byte nonce, 16-byte tag, encrypted JSON. At least 40 bytes. |

``NaClBox`` is DERP's purpose-specific wrapper: it seals and opens with a `NodePrivateKey` and the server's `DerpServerPublicKey`, generates nonces from the platform's cryptographic random number generator, and reduces every failure to ``HandshakeError/encryptionFailed`` or ``HandshakeError/authenticationFailed`` without key material or backend details.

## Driving the state machine

``ClientHandshake`` is a synchronous, noncopyable value that owns the node key pair; it has no I/O, tasks, locks or timers. The `DERPNative` client feeds it bytes and writes what it produces. Its ``ClientHandshake/phase`` advances through:

`awaitingServerKey` → `awaitingClientInfo` → `clientInfoPending` → `readyToSend` → `authenticated`

- ``ClientHandshake/receiveServerKey(from:atEOF:)`` checks the greeting's header as soon as five bytes are present: the type must be ServerKey and the length 40–1,024 bytes, or the call throws ``HandshakeError/invalidGreeting`` before the caller buffers the body. It then checks the magic and rejects a low-order X25519 public key before recording the server key. It returns `false` while more input is needed.
- ``ClientHandshake/makeClientInfo(to:)`` appends a ClientInfo frame with a fresh nonce. It does not make the client ready to send.
- ``ClientHandshake/clientInfoSent()`` is called by the I/O owner after that write has succeeded. Only then is ``ClientHandshake/canSend`` true, so a failed or partial write never grants permission to send packets.
- ``ClientHandshake/receiveServerInfo(from:atEOF:)`` accepts ServerInfo once sending is allowed. It checks the header (type, at least 40 bytes, at most 1 MiB), opens the box and decodes the JSON. Only after both succeed does ``ClientHandshake/serverInfo`` change and the phase become `authenticated`. It may be called again for each later ServerInfo, and every update is authenticated and decoded the same way.

Every receive leaves bytes after the consumed frame in the caller's buffer, so packets coalesced with the greeting are not lost. Any error, EOF before a required message (``HandshakeError/unexpectedEOF``), an out-of-order call, or a call to ``ClientHandshake/fail()`` after a failed write or cancellation moves to the terminal `failed` phase and clears the published server information. A failed handshake cannot be reused.

The initializer is `consuming`, so the key pair moves into the handshake and cannot also be used elsewhere; crypto calls borrow the private key only for the synchronous operation. Public keys and nonces are `InlineArray` values, and frame bodies are borrowed spans, so no `unsafe` code is involved.

## Client and server information

``ClientInfoPayload`` always encodes `{"CanAckPings":false,"version":2}`: an ordinary client's capabilities in Go's field names, with no mesh credential.

``ServerInfoPayload`` decodes Go's server information with Go's `encoding/json` rules, using the pieces described in <doc:/documentation/JSONSupport/GoJSONPolicy>:

- `version`, `TokenBucketBytesPerSecond` and `TokenBucketBytesBurst` match case-insensitively with Go's simple folding; underscores are not ignored, so `token_bucket_bytes_burst` is an unknown field.
- Values are native signed `Int`s, defaulting to zero. Fractions and exponents (`2.0`, `2e0`), quoted numbers and out-of-range values reject.
- Fields apply in wire order: a later duplicate overwrites an earlier one, and `null` leaves the previous value. A top-level `null` yields the defaults.
- Unknown fields are skipped but still syntax-checked. Trailing commas, comments, trailing data and non-objects reject.

Every failure is ``HandshakeError/invalidJSON``. The rate values are recorded as metadata only; no send-rate limiting is implemented.

Both payloads are serialized and deserialized with swift-serialization, so DERP's ThreadSanitizer coverage is subject to that dependency's BasicContainers instrumentation exception and its removal condition (<doc:/documentation/JSONSupport/SerializationDependency>); DERP has no sanitizer exception of its own.

## Reference behavior

Swift follows Go throughout the handshake because Go's client and server are the wire authority. The pins are tailscale-rs v0.7.1 (`crates/net/underlay/ts_derp/src/client.rs` and `frame/body/{server_key,client_info,server_info}.rs`, behaviorally unchanged since v0.6.1) and Go tailscale v1.90.0 (`derp/derp_client.go`, `derp/derp.go`, `derp/derpserver/derpserver.go`). Both references use the same box construction, and the authenticated vectors match both.

### D2: greeting size

Swift accepts a ServerKey body of 40–1,024 bytes and checks the bound from the header, before buffering. Go's greeting reader caps the body at 1,024 bytes. Rust accepts any body of at least 40 bytes up to its generic 65,536-byte frame limit, so a 1,025-byte greeting with a valid prefix passes Rust and fails Go. Both tolerate extension bytes after the 40-byte prefix. Go is followed.

### D17: ServerKey admission

The shared native and browser handshake rejects a low-order server key as `invalidGreeting` before writing ClientInfo. This follows [Go `c896e0c`](https://github.com/tailscale/tailscale/commit/c896e0c27a398694b44843ec2c86ec971307eb63). The pinned Rust client and older Go client accept the key at this boundary. The underlying NaCl primitive retains its historical compatibility vectors.

### D3: JSON field names, integers and version

| Concern | Rust | Go | Swift |
| --- | --- | --- | --- |
| Client capability names | `can_ack_pings`, `is_prober` | `CanAckPings`, `IsProber` | Go's |
| Client mesh field | `mesh_key: "none"` | `meshKey`, a credential that ordinary clients omit | Omitted |
| Server rate fields | Exact `tokenBucketBytesPerSecond` / `tokenBucketBytesBurst`, optional signed 32-bit | Emits capitalized names; case-insensitive decoding; native signed integers defaulting to zero | Go's |
| Server version | Must be 2; a missing version defaults to 0 and fails | Parsed, never rejected for its value | Go's: any value is accepted |

Because Go ignores case but not underscores, Rust's snake_case capability names convey nothing to Go; today's `false` values hide the mismatch. Rust likewise ignores Go's capitalized rate fields, and a value above `Int32.max` separates the two integer ranges on a 64-bit host. The literal `"none"` must not be renamed into `meshKey`: that field is a credential, not a mode sentinel.

### D4: send readiness and repeated server information

Rust returns a client only after authenticated ServerInfo, and treats a later ServerInfo as an unexpected frame. Go returns as soon as ClientInfo is written, to avoid a startup round trip, and authenticates ServerInfo in its receive loop, including later updates. Swift follows Go: a successful ClientInfo write permits sending, authenticated ServerInfo is a separate milestone, and each update is authenticated before it replaces the previous information. Being ready to send does not mean the server has confirmed registration.

Rust holds the framed read and write halves behind Tokio mutexes, borrows the node key pair during the handshake, builds a `SalsaBox` per direction and allocates its JSON and ciphertext vectors. Swift keeps the same three steps in a synchronous value without I/O and does not reproduce that structure.

The handshake vectors, `Tests/DERPTests/Fixtures/HandshakeVectors.swift`, are ten fixed-key boxes on which RustCrypto `crypto_box` 0.9.1 (the crate behind `ts_derp` v0.7.1) and Go `x/crypto` v0.38.0 agree byte for byte. The generator fails if the two references disagree. The Rust side is the exactly pinned `crypto_box = "=0.9.1"` in `Benchmarks/RustReference/Cargo.toml` (with `crypto_secretbox` 0.1.1, `curve25519-dalek` 4.1.3, `salsa20` 0.10.2 and `poly1305` 0.8.0 in its chain), built as a separate reference executable:

```sh
python3 scripts/references/fixtures.py write derp-handshake
python3 scripts/references/fixtures.py check derp-handshake
```

## Validation

`HandshakeTests`, `NaClBoxTests`, `NaClParityTests`, `InfoPayloadTests`, `InfoCompatibilityTests` and `InfoSyntaxRegressionTests` in `Tests/DERPTests` cover the reference vectors, short or mistyped greetings, wrong magic, the greeting bounds, wrong keys, every truncated nonce/tag/ciphertext boundary, altered tags, authenticated malformed JSON, Go field spellings, defaults, version tolerance, EOF and out-of-order calls. A compile-time probe checks that the handshake can be mutated through a borrow and cannot be copied.

```sh
scripts/validation-swift.py test --no-parallel --filter DERPTests
scripts/checks/check-ownership.py derp
scripts/fuzz-wire.sh --replay
scripts/benchmarks/bench.py run derp-handshake NEW_CANDIDATE
```

`scripts/interop/live.py run derp` completes this handshake against a stock Go `derper`; its procedure is part of the `DERPNative` client article.
