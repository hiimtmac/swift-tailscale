# The WireGuard handshake

Run one peer's Noise IKpsk2 handshake, authenticate its MACs and cookies, and reject replayed initiations.

## Overview

Before two WireGuard peers can exchange data they agree on fresh keys. The *initiator* sends a 148-byte initiation; the *responder* checks it and returns a 92-byte response; both then derive a pair of directional keys. The exchange uses the Noise IKpsk2 pattern from the `Noise` module, with the WireGuard prologue `WireGuard v1 zx2c4 Jason@zx2c4.com` and an optional 32-byte preshared key.

``Handshake`` holds one peer's side of that exchange. It performs no socket I/O and allocates no session IDs: ``Endpoint`` supplies IDs and timestamps and sends the bytes it returns. The message layouts are in <doc:WireGuardMessages>.

## The exchange

Initiator:

1. ``Handshake/initiate(staticKey:senderID:timestamp:)`` writes an initiation, stores the pending Noise secrets with the sender ID and MAC1, and starts the retry and failure timers described in <doc:TunnelTimers>.
2. `finish(packet:staticKey:psk:)` accepts a response only if it parses, names the pending ID as receiver, passes MAC checks and completes Noise. It returns a ``HandshakeSession``: the two directional keys plus local and peer IDs, which the caller turns into a ``BidiSession``.

Responder:

1. ``ReceivedInitiation`` parses an initiation, verifies its MACs and decrypts the initiator's static key. The endpoint looks that key up, then ``Handshake/authenticate(_:staticKey:)`` authenticates the payload with the peer's static-static agreement and returns a ``ReceivedHandshake`` with the timestamp. ``ReceivedHandshake/init(packet:staticKey:macs:)`` does both steps for callers without peer state. Only the 108-byte Noise field is copied and decrypted; the caller's packet is not modified.
2. ``Handshake/respond(to:senderID:psk:)`` checks that the key belongs to this peer and that the timestamp is newer than any accepted before, then writes the response. It consumes the ``ReceivedHandshake``, so one initiation cannot produce two responses.
3. The responder keeps a *tentative* ``BidiSession`` until the initiator proves it finished: ``Handshake/confirm(inPlace:)`` authenticates the first real transport packet and only then hands over the session, together with that packet's replay mark. A packet that fails to authenticate leaves the tentative session in place.

The static-static Diffie-Hellman result depends only on the two static keys, so each ``Handshake`` computes it at the peer's first handshake, in either role, and reuses it, as wireguard-go's `precomputedStaticStatic` does (tailscale-rs repeats it every time). That removes one of the two X25519 operations from each later initiation and receipt. Go computes it when the peer is added; computing it at the first handshake instead costs nothing for configured peers that never connect. The value lives in the peer's handshake state, so a removed or re-keyed peer (W5) and a new local key, which creates a new endpoint, never reuse it. A low-order peer key fails the agreement, and so the handshake, exactly as before, and the failure is not cached. Because the responder looks the sender up before authenticating the payload, an initiation from an unknown key is dropped without the agreement; the outcome, a dropped initiation, is the same.

Starting a new attempt, or responding to a new initiation, replaces the previous one. Rejected input leaves the existing state untouched. Responding keeps the replaced attempt's retry timer, so initiations that cross on the wire are retried rather than stalled (W11, below). Failures are typed as ``TunnelHandshakeError`` so callers can tell framing, MAC, routing, state, replay and Noise failures apart; the Rust reference returns `None` for all of them.

## Timestamps

An initiation carries a 12-byte TAI64N timestamp: big-endian seconds offset by 2⁶² + 10, then big-endian nanoseconds. ``TAI64N`` treats it as an ordered counter, never as a reading of the remote clock, and imposes no freshness bound.

Locally, ``TAI64NClock`` turns caller-supplied Unix time into timestamps. It clears the low 24 nanosecond bits and, if wall time goes backwards or repeats, advances the last value by 2²⁴ ns instead. Like Rust, that step carries into the seconds only when the 32-bit nanosecond field overflows rather than at one billion; this is a sequencing device, not a civil-time type. Wall time comes from the caller so this layer does no clock I/O; deadlines use the injected monotonic `Clock`.

On receipt, a responder rejects a timestamp less than or equal to the last one it accepted from that peer with `replayedTimestamp`. The remembered value changes only after a response is built, and abandoning a pending attempt keeps it. Because Noise authentication and the peer check come first, a forged or misdirected initiation cannot advance it.

## MACs and cookies

Each handshake message ends with two 16-byte MACs:

| Field | Key | Covers |
| --- | --- | --- |
| MAC1 | BLAKE2s-256 of `mac1----` and the receiver's public key | everything before MAC1 |
| MAC2 | the current cookie, or all zeros without one | everything before MAC2, including MAC1 |

Both use keyed BLAKE2s with a 16-byte digest (`Blake2s128MAC` in `CryptoPrimitives`): the parameter block carries digest length 16 and the real key length, and the padded key fills the first block. That is neither HMAC nor a truncated BLAKE2s-256. Verification scans all 16 bytes without an early exit; on its own that is not a guarantee of constant time on every compiler. MAC1's key derives from a public key, so it is a cheap check that the message was meant for this receiver, not proof of identity; Noise authenticates the peer.

``MACSender`` holds outbound cookie state. A ``CookieReply`` is opened with XChaCha20-Poly1305 under a key derived from `cookie--` and the peer's public key, with the pending initiation's MAC1 as associated data. XChaCha is built from an HChaCha20 subkey over the first 16 nonce bytes and the existing ChaCha20-Poly1305 adapter with four zero bytes plus the last eight nonce bytes, because the approved swift-crypto version has no XChaCha API. A reply is considered only if its receiver ID matches the pending initiation, and the cookie is replaced only on successful decryption. It expires 120 seconds later on the injected clock; at exactly 120 seconds it is already expired. Replies that arrive with no initiation pending are ignored.

``MACReceiver`` verifies MAC1 only. The pinned reference also requires MAC2 to be zero because it never issues cookies; this endpoint issues them under load (W8, <doc:TunnelEndpoint#Under-load-handshake-defenses>), after which a peer sends a nonzero MAC2 for two minutes, so MAC2 is checked only by the endpoint's under-load guard and is otherwise ignored, as in wireguard-go. Cookie replies are sealed with the same XChaCha20-Poly1305 construction. Inline temporary key material is not securely erased.

## Ownership

``Handshake``, ``MACSender``, ``ReceivedHandshake`` and ``HandshakeSession`` are `~Copyable`, so pending secrets and cookie state cannot be duplicated. The local private key is borrowed for each operation. Rust stores `None`, `Initiated(SentHandshake)` or `Responded(Box<BidiSession>)` and restores the sent state by moving it out and back on failure. Swift keeps two private optionals, at most one of them present: optional chaining mutates the pending Noise state in place, so an authentication failure leaves it as it was, and `Optional.take()` moves a confirmed session out exactly once. This also avoids the responder's separate box.

Packets are built in `InlineArray<148, UInt8>` and `InlineArray<92, UInt8>` through `OutputSpan`, without pointers. The native X25519 and AEAD calls still allocate inside the approved swift-crypto adapter.

## Toolchain constraints

- Swift 6.4 has no `Optional.mutableRef`, which is why the two optional owners above are separate fields with an invariant rather than one enum. Revisit when the standard library provides in-place access to a noncopyable payload.
- Spans passed to Noise's throwing initializers are bound to named locals (`prologue`, `payload`) because the compiler rejects some temporaries there. No lifetime override is used.

## Reference behavior

Reference difference **W1**. Swift rejects an authenticated initiation whose timestamp is not strictly newer than the last accepted one, so a captured initiation cannot be replayed. The pinned Rust `Handshake::respond` (tailscale-rs v0.7.1, `crates/net/protocol/ts_tunnel/src/handshake.rs`) declares `last_seen_timestamp` but never assigns it, and its comparison would accept an equal timestamp even if it did. Go (`tailscale/wireguard-go` `v0.0.0-20260904160635-24b5b6917431`, `device/noise-protocol.go`) rejects `!timestamp.After(lastTimestamp)` and then updates the stored value. Swift follows Go. The exception covers only this replay check; it adds no wall-clock freshness test.

### W11: crossed and stale handshakes

Reference difference **W11**. In the pinned Rust `Handshake::respond` (tailscale-rs v0.7.1), answering an initiation discards this side's own attempt together with its retry, and `Endpoint::maybe_initiate` refuses while any handshake is active; the source marks it `TODO: tie-breaker for simultaneous initiation`. When both peers initiate within one one-way delay, each answers the other and drops the response to its own discarded attempt. Neither can then initiate, so traffic stalled for the 180-second tentative-session cleanup, which also dropped the queued packets. Replaying a recorded initiation after timestamp state was lost had the same effect for 180 seconds at a time.

tailscale/wireguard-go (`a1800e9c5305`) recovers in about five seconds. Its retransmit timer is armed with up to 334 ms of jitter when an initiation is sent (`device/timers.go` `timersHandshakeInitiated`) and deleted only when a handshake completes (`timersHandshakeComplete`), not when a response is sent. A send with no current keypair initiates, rate-limited to one initiation per `RekeyTimeout` since the last one sent (`device/send.go` `SendHandshakeInitiation`); responses do not count.

Swift follows Go in two bounded ways:

- Responding while an attempt is pending keeps that attempt's retry and its original 90-second failure deadline, adding a fresh 0–334 ms jitter so two endpoints do not retry in lockstep. The retry fires no sooner than `RekeyTimeout` after the response, then replaces the tentative session. Confirming the tentative session, or its expiry, drops the carried retry.
- A tentative session blocks a send-triggered initiation for `RekeyTimeout` (5 s) from the response only. After that its confirmation is presumed lost and an initiation replaces it. Within the five seconds, Rust's behavior is unchanged, so the ported `responder_timeout_with_packets` still holds.

Go keeps a responder's tentative keypair alive across a new initiation; this type keeps one owner, so a confirmation that arrives after the replacement is dropped and the following handshake completes instead. The five-second floor on a carried retry exists for that reason: without it, a retry firing within one round trip of a newer response replaced that session and lost the peer's first data packet (2 of 20 crossed-initiation runs in the first trial). `CrossedInitiationTests` covers crossed initiations over a 30 ms link (20 runs, each recovering through the jittered retry) and a stale tentative session yielding to a send.

Everything else follows Rust, including the limited cookie support: MAC2 is generated from a received cookie, but cookies are never issued and nonzero MAC2 is rejected.

## Validation

`HandshakeTests.swift` and `TimestampTests.swift` keep the upstream `ts_tunnel::handshake::tests` and `ts_tunnel::time::test` names, including the `xyzzy` and `plover` plaintext exchange, now carried over full transport framing. `HandshakeSafetyTests.swift` corrupts every initiation and response Noise byte with a recomputed MAC1 and covers malformed lengths, wrong keys, PSKs and IDs, failed confirmation and timestamp replay. `MACTests.swift` checks 30 keyed-hash vectors (also matched against Python `hashlib`), 16 encrypted cookies and 32 complete MAC trailers from the unmodified Rust `MACSender`:

```sh
python3 scripts/references/fixtures.py check cookie
```

The wire fuzzer recomputes MAC1 so arbitrary initiation bytes reach Noise (`scripts/fuzz-wire.sh --time 60`). The pure keyed BLAKE2s code is part of the Embedded (`aarch64-none-none-elf`) and Wasm (`wasm32-unknown-none-wasm`) compile probes; native X25519 and AEAD are not implemented on those targets. `scripts/benchmarks/bench.py run tunnel-handshake NEW_CANDIDATE` compares MAC, cookie and full-exchange costs with Rust.

## Topics

### Handshake state

- ``Handshake``
- ``ReceivedHandshake``
- ``HandshakeSession``
- ``TunnelHandshakeError``

### Timestamps

- ``TAI64N``
- ``TAI64NClock``

### MACs and cookies

- ``MACSender``
- ``MACReceiver``
