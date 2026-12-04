# Transport sessions

Encrypt and authenticate WireGuard data packets in place, and reject replayed or out-of-window counters.

## Overview

After a handshake, each peer has one key for sending and one for receiving. Every data packet is sealed with ChaCha20-Poly1305 under the sending key and a 64-bit *counter* that is never reused with that key. The receiver uses the counter for two things: it forms the AEAD nonce, and a *replay window* remembers which recent counters have already been accepted, so a captured packet cannot be delivered twice while moderate reordering is still allowed.

| Bytes | Field |
| --- | --- |
| 0 | type `4` |
| 1–3 | reserved, zero |
| 4–7 | receiver's session ID, little-endian |
| 8–15 | counter, little-endian |
| 16… | ciphertext |
| last 16 | Poly1305 tag |

The nonce is four zero bytes followed by the little-endian counter; there is no associated data. An empty plaintext yields a 32-byte keepalive. This layer adds no padding.

## Owners

``BidiSession`` owns the sending cipher, its counter generator and one ``ReceiveSession``. ``ReceiveSession`` owns the receiving cipher, the local session ID and the ``ReplayWindow``. Both are `~Copyable` and `Sendable`: a session can move to another owner, but a copy could send two packets with the same counter, which would break the cipher's security. Their `mutating` methods need exclusive access, so the single task that owns the endpoint serializes use without a lock. Rust instead shares its sender behind a mutex around the nonce generator.

`Noise.Session` hands over its keys through `withDirectionalKeys`, a consuming method whose closure consumes both ciphers and may return a noncopyable value. That is how ``BidiSession/init(_:clock:)`` picks the send and receive directions from the handshake role without copying a key. ``BidiSession/intoReceiveSession()`` consumes a session and keeps only its receive half and replay history, which ``Session`` uses to keep accepting packets on the previous key during a rekey (see <doc:TunnelTimers>).

## Sending

``BidiSession/encrypt(inPlace:)`` takes a `MutableSpan<UInt8>` laid out as 16 bytes of header room, the plaintext, then 16 bytes of tag room. It fails with `invalidMessage` before reserving a counter if the span is shorter than 32 bytes. Once reserved, a counter is never handed out again, even if sealing fails. The last counter a session can send is `UInt64.max - 16384`; reserving another is a precondition failure, as in Rust.

## Receiving

``BidiSession/decrypt(inPlace:)`` (and the same method on ``ReceiveSession``) checks, in order:

1. at least 32 bytes and type `4`;
2. the receiver ID is this session's;
3. ``ReplayWindow/check(_:)`` says the counter is eligible;
4. the tag authenticates.

Only after step 4 does ``ReplayWindow/set(_:)`` record the counter. Every failure leaves both the caller's bytes and the replay history unchanged, so a forged packet with a huge counter cannot push valid packets out of the window. On success the method returns the plaintext's range within the caller's buffer: header and tag stay where they were, so no bytes are shifted. Rust removes the framing from a growable `PacketMut` instead.

This layer checks only the type byte; reserved-byte policy belongs to <doc:TunnelEndpoint#Receive-gate>.

## The replay window

``ReplayWindow`` implements RFC 6479 with Go's sizes. It stores the highest accepted counter and a ring of 128 `UInt64` words (8,192 bits, 1,024 bytes inline). A counter is eligible if it is:

- below the receive limit `UInt64.max - 8192` (`2^64 - 8193`); the limit itself is rejected even with a valid tag;
- newer than the highest accepted counter; or
- at most 8,128 behind it, inclusive, and not yet marked.

So after counter 20,000, an unseen 11,872 is accepted and 11,871 is too old; 8,129 counter values are eligible. The ring has one more word than the window needs, so advancing clears the words being recycled instead of shifting the bitmap; a jump of 128 words or more clears the whole ring.

`check` is `mutating` even though it changes nothing. On Swift 6.4, reading the inline bitmap through a non-mutating method copied all 1,024 bytes into the caller and again into the check in optimized builds; neither `borrowing` parameters, a read-only `Span`, a noncopyable wrapper nor a borrowing accessor removed every copy. Exclusive access lets `blocks.mutableSpan` borrow the bitmap in place, and the receive path already has exclusive access. Noncopyability prevents semantic duplication of an owner; it does not promise that the compiler never moves bytes.

## Toolchain constraints

- Swift 6.4 cannot partially consume stored properties of a non-frozen noncopyable type from another module, which is why keys leave `Noise.Session` through `withDirectionalKeys` rather than by destructuring.
- Mutable subranges use `MutableSpan._mutatingExtracting`, the safe spelling this toolchain requires; `extracting` is deprecated for mutation.
- The designated initializer sets the nonce generator explicitly: a default stored value combined with delegating whole-`self` initialization triggered a conditional-initialization diagnostic.

Revisit each when an adopted toolchain lifts the restriction.

## Reference behavior

Reference difference **W2**. Swift accepts a counter up to 8,128 behind the newest and rejects counters at or above `UInt64.max - 8192`, because Go is the wire authority and its receive policy decides which packets a peer can expect to be accepted.

| Property | Rust (tailscale-rs v0.7.1) | Go and Swift |
| --- | --- | --- |
| Oldest eligible unseen counter | newest − 191 | newest − 8,128, inclusive |
| Eligible counter values | 192 | 8,129 |
| Receive cutoff | none | reject ≥ `2^64 - 8193` |
| Bitmap | 4 words, 32 bytes | 128 words, 1,024 bytes |

Go is `tailscale/wireguard-go` `v0.0.0-20260904160635-24b5b6917431`: `replay/replay.go` `ValidateCounter`, `RejectAfterMessages` in `device/constants.go`, called from `device/receive.go`. Rust is `crates/net/protocol/ts_tunnel/src/replay.rs` at v0.7.1. Swift keeps Rust's check-then-set API and checks before the expensive authentication; Go checks and marks together afterwards. Both accept the same authenticated counters.

The exception covers receive only. The send limit stays Rust's `UInt64.max - 16384`, and Rust's nonce-exhaustion tests are unchanged.

`Tests/TunnelTests/Fixtures/GoReplayVectors.swift` holds 9,992 decisions from the pinned Go implementation, checked against a set-based Python oracle; for its first 4,096 the original Rust decision is kept too, and the 1,499 that differ are asserted. The generator copies the cached Go `replay` package and its tests into build scratch, changes only the package declaration, runs the upstream `TestReplay` and then records the decisions. Regenerating it needs a local Go toolchain and the SHA-256-verified source cache; module and network fetches are disabled, and no Go dependency enters the Swift or Cargo manifests:

```sh
python3 scripts/references/fixtures.py check go-replay
```

## Validation

`ReplayWindowTests.swift` and `SessionTests.swift` keep the upstream `ts_tunnel::replay::tests` and `ts_tunnel::session::tests` names; where a Rust expectation assumed the 192-counter window, the Go result is asserted explicitly. `GoReplayTests.swift` ports Go's complete `TestReplay` and checks the exact window edge at every bit position. `TransportSafetyTests.swift` covers every truncation and authenticated-byte mutation, wrong keys and IDs, forged high counters and empty keepalives, using 80 encrypted packets from a kernel built on the pinned Rust `session.rs` and RustCrypto; Swift rejects the ones whose counter is above Go's cutoff. The same fixture (`Fixtures/TransportVectors.swift`) keeps 4,096 decisions from the unedited Rust `replay.rs`:

```sh
python3 scripts/references/fixtures.py check transport-session
```

`scripts/benchmarks/bench.py run tunnel-transport NEW_CANDIDATE` measures replay tracking and round trips against Rust, including a retained replay-window regression.

## Topics

### Sessions

- ``BidiSession``
- ``ReceiveSession``
- ``TransportError``

### Replay protection

- ``ReplayWindow``
