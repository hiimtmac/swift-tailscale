# The TS2021 control transport

Authenticate the control server with a Noise IK handshake and carry the control-plane byte stream in encrypted, counter-numbered records.

## Overview

Every node talks to its control server over a connection Tailscale calls *TS2021*. The client opens an HTTP request, upgrades it, and from then on both directions are a private byte stream that carries HTTP/2. TLS is not enough on its own: the client must prove that it holds its long-lived *machine key*, and must know that it reached the server whose public key it fetched earlier. Noise IK gives both. *Noise* is a framework for building key-exchange handshakes from Diffie-Hellman operations; in the *IK* pattern the initiator already knows the responder's static public key and sends its own static key encrypted in the first message. After one round trip both sides hold two ChaCha20-Poly1305 keys, one per direction.

This module implements the handshake messages and the record layer. Fetching the server key, the HTTP upgrade, HTTP/2, early payloads and deadlines belong to the enclosing connection in `ControlNative`. The same handshake engine (``HandshakePattern``, ``SentHandshake``) also drives WireGuard's IKpsk2 handshake; that use is described with the tunnel.

## Wire format

The handshake runs inside the HTTP upgrade. The 101-byte initiation travels as the Base64 `X-Tailscale-Handshake` request header; the response is the first 51 bytes after the `101 Switching Protocols` reply. All lengths are big-endian.

| Message | Bytes | Layout |
| --- | ---: | --- |
| Initiation | 101 | UInt16 capability version, type `1`, UInt16 length `96`, 96-byte Noise IK message |
| Response | 51 | Type `2`, UInt16 length `48`, 48-byte Noise IK message |
| Record | 19–4,096 | Type `4`, UInt16 length of ciphertext plus tag, ciphertext, 16-byte tag |

The Noise prologue is the ASCII text `Tailscale Control Protocol v<version>`, so the cleartext version in the initiation is authenticated: a server that sees a different version fails the handshake. `Control` supplies its current capability version, 130.

Records follow these rules:

- A record carries at most 4,077 plaintext bytes (4,096 minus the 3-byte header and 16-byte tag). Longer writes are split into several records.
- Writing zero bytes emits nothing. A received record with an empty payload is valid, consumes a nonce, and is skipped by the byte-stream reader; it is not end of stream.
- Each direction has its own counter starting at zero. The 12-byte AEAD nonce is four zero bytes followed by the counter as a **big-endian** UInt64. WireGuard uses little-endian counters; do not share helpers. No associated data is authenticated.
- `UInt64.max` is never used as a nonce. Reaching it is `ControlNoiseError.nonceExhausted`, a terminal error.

## Accepting and rejecting input

Every failure is terminal for the direction that saw it. The receive side checks the header before it waits for a body, so an attacker cannot make it buffer a length it chose:

1. A response whose first three bytes are not `02 00 30` fails as soon as those bytes arrive (`invalidHeader` or `invalidLength`), before waiting for the rest. ``ControlNoiseHandshake/validateResponseFraming(_:)`` performs the same stateless check, and the fuzzer calls it before any cryptography.
2. A record whose type is not `4` is `invalidHeader`. That includes the plaintext error messages the protocol defines; their text is unauthenticated, so it is never surfaced as a server diagnostic.
3. A record length outside 16…4,093 is `invalidLength`, again from the header alone.
4. End of stream with a partial header or body is `incompleteFrame`; end of stream on a record boundary is a clean EOF.
5. A tag that does not verify is `authenticationFailed`. No plaintext from that record is returned, the receive cipher is destroyed, and every later read fails with the same error.

## Ownership

``ControlNoiseHandshake`` holds the pending ephemeral key and transcript for a single attempt. It *borrows* the machine private key for both initiation and completion, so the caller keeps its long-lived identity for later connections:

```swift
let handshake = try ControlNoiseHandshake(
    machineKey: machineKey, controlKey: serverKey, version: 130)
// send handshake.initiation in the upgrade request ...
let session = try handshake.finish(response: bytes, machineKey: machineKey)
```

`finish` and `complete` are `consuming`, so a handshake cannot be finished twice, on success or failure. `complete` also keeps any encrypted records that arrived in the same read as the response, and hands the NIO iterator on to the reader so none are lost.

``ControlRecordCodec`` owns one cipher and its counter. The generic `Direction` parameter is an empty marker, ``ControlTx`` or ``ControlRx``; constrained extensions give the send codec only `encode` and the receive codec only `decode`, with no runtime cost. The codec is `~Copyable` because a copy would duplicate a key and counter pair and reuse nonces. Its cipher is optional so that `close()` releases it and later calls fail with `closed`.

``ControlNoiseReader`` and ``ControlNoiseWriter`` turn records into a byte stream over a NIO async channel. Each has exactly one mutable owner: the reader keeps partially received records and unread plaintext between reads, and the writer assigns counters and writes in one place. NIO's `executeThenClose` scope owns the socket, and its async writer provides flushing and backpressure. ``ControlNoiseConnection/withStreams(_:)`` consumes the connection and hands both directions to a scoped closure; the writer is `Sendable`, so it can run in an `async let` child while the parent task reads. Cancellation is checked before buffered data is published and after every suspended read, and a cancelled or failed direction stays failed.

The production HTTP/2 connection does not use the reader and writer: it puts the same two codecs in a NIO channel handler (`ControlNoiseHandler` in `Control`) on the event loop.

## Buffers

Encryption happens in place in NIO's `ByteBuffer`, without `unsafe` code. The codec appends the header and plaintext, then encrypts only the appended payload through a typed mutable view of the buffer:

```swift
var raw = buffer.mutableReadableBytesSpan          // exclusive borrow
var bytes = MutableSpan<UInt8>(mutating: &raw)     // typed view of that borrow
```

`&raw` lends mutable access; it is not a pointer conversion. Both views are local to one synchronous cryptographic call, and the compiler rejects any conflicting access while they live. The tag is appended after the borrow ends. Offsets are relative to the readable region, so a buffer with a nonzero reader index or existing contents works.

Two compiler constraints shape this code:

- NIO's convenience accessor `mutableReadableBytesUInt8Span` is disabled in swift-nio because of [swiftlang/swift#81218](https://github.com/swiftlang/swift/issues/81218), which still reproduces on Swift 6.4. Converting the raw view locally avoids the composition that issue breaks.
- Use the borrowing `MutableSpan(mutating:)` initializer. On Swift 6.4 the consuming `MutableSpan(mutableBytes:)` form compiled, but optimized builds allocated and immediately released a 32-byte object on every conversion.

Decoding copies the ciphertext once into a new, exactly sized output buffer and decrypts that buffer in place. The copy is bounded to 4,077 bytes and means a retained plaintext record never keeps the whole receive buffer alive. NIO buffers are copy-on-write even for disjoint slices, so relying on a shared slice would copy anyway.

## Reference behavior

The codec ports `ts_control_noise` (`crates/control_plane/ts_control_noise/src/codec.rs`) from tailscale-rs v0.7.1, with the receive policy of Go `control/controlbase/conn.go` (tailscale v1.90.0, retained in `Validation/Interop/GoDERP/historical.mod`). Where they differ, Swift follows Go, the project's wire authority. Valid traffic is identical in all three.

| ID | Input | Rust | Go and Swift |
| --- | --- | --- | --- |
| CN1 | Record longer than 4,096 bytes, or shorter than its tag | No wire bound; subtracts the tag length before checking it | Go bounds reads and its AEAD rejects short ciphertext; Swift rejects both from the header, before buffering or decrypting |
| CN2 | Plaintext error record after the handshake | Logged and skipped | Rejected; only type `4` is accepted |
| CN3 | Authentication failure | Cipher kept | Receive cipher cleared; later reads fail |
| CN4 | Counter reaches `UInt64.max` | Assertion | Typed terminal error |

Swift additionally ends the stream on any malformed framing and validates the response header before buffering its body. These choices add no message types and accept no message the references reject. The malformed-input rows come from source review and the regression tests below; the live Go probe exercises valid traffic only. The question to the Rust maintainers, whether these are intentional, has not been sent.

The record layer depends on NIOCore, so the TS2021 transport is native-only.

## Validation

`Tests/NoiseTests/ControlRecordTests.swift` keeps all five upstream `ts_control_noise::codec::test` cases under their Rust names with deterministic boundary samples in place of proptest, plus the three saved proptest regressions. `ControlNoiseReferenceTests.swift` decrypts ciphertext recorded from the pinned Rust codec, including nonce carries at 255/256 and maximum-size records. `ControlNoiseSafetyTests.swift` covers the hostile-input rules, nonce exhaustion from `UInt64.max - 1`, truncated EOF at every split, retained and aliased buffers, cancellation, and handshake binding. `scripts/checks/check-noise-state.sh` compile-checks that the codec and the handshake cannot be copied and that a receive codec cannot encrypt. The live Go probe sends 260 varied payloads in each direction, including short server writes; it does not exercise the HTTP upgrade, HTTP/2 or registration.

```sh
# Check the Rust ciphertext fixture reproduces (`write control-noise` regenerates it).
python3 scripts/references/fixtures.py check control-noise
# The upstream Rust tests and Go vet run in the reference check after a pin review.
make reference-check
# Exchange varied payloads with unmodified Go controlbase over loopback TCP.
scripts/interop/live.py run control-noise
# Record codec benchmark against Rust, with allocation controls.
scripts/benchmarks/bench.py run control-noise NEW_UNUSED_SNAPSHOT
```

The `ParserFuzz.controlNoise` fuzz target exercises response framing and record decoding.
