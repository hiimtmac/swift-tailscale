# Authenticated Disco packets

Seal a Disco message for a peer's Disco key and open received packets, knowing exactly what a successful open does and does not prove.

## Overview

Every Disco message (<doc:DiscoWire>) is sent inside a NaCl *box*. The sender combines its Disco private key with the recipient's Disco public key using X25519, derives a key with HSalsa20, and encrypts and authenticates the message with XSalsa20-Poly1305 under a 24-byte nonce. The packet carries the sender's public key and the nonce in the clear, then the 16-byte Poly1305 tag *before* the ciphertext. ChaCha20-Poly1305 is a different construction and cannot replace it. The box primitive is `CryptoPrimitives`' `SalsaBox` (<doc:/documentation/CryptoPrimitives/NaClBoxes>); key agreement is in `Keys` (<doc:/documentation/Keys/KeyAgreement>).

``CryptoBox`` is stateless; the only reusable state is a caller-owned ``SharedKey`` (<doc:DiscoCrypto#Precomputed-shared-keys>). Opening a box establishes only that the plaintext was sealed with key material matching the claimed sender and this recipient. It does **not** establish that the sender is a configured peer, that a transaction is outstanding, or that the packet is fresh: replaying a captured packet opens again. Those checks belong to the dataplane's Disco exchange, which must apply them to every opened packet.

## Sealing

``CryptoBox/seal(_:to:using:)`` generates a fresh random 192-bit nonce for each message; this is the only sealing call production code should use. ``CryptoBox/seal(_:to:using:nonce:)`` takes an explicit nonce for reference vectors, and a nonce must never repeat for the same pair of keys.

- The plaintext must hold at least the two type and version bytes, or the call throws `CryptoError.wire(.tooShort)`.
- The key is borrowed as a `DiscoKeyPair`, so its cached public key fills the header without being derived again, and the caller keeps the key afterwards.
- A key-agreement failure throws ``CryptoError/encryptionFailed``.
- The result is a `UniqueArray<UInt8>` with exactly one owner. Its capacity is reserved for the whole packet, and the existing wrapper writer fills it through `edit`, which lends an `OutputSpan`.

## Opening

``CryptoBox/open(_:using:)`` borrows a `DiscoPrivateKey` and returns the decrypted message:

1. Bytes that are not a structural Disco packet throw `CryptoError.wire(_:)` with the wrapper error.
2. A failed key agreement or a failed tag check throws ``CryptoError/authenticationFailed`` and returns no bytes.
3. An authenticated message shorter than two bytes throws `CryptoError.wire(.tooShort)`.

Other body errors are left to the ``Plaintext`` accessors, so an authenticated but malformed body is distinguishable from a forgery. The returned array is the cipher's own output; ``Plaintext`` and its views borrow it, and the compiler prevents those views from escaping the array. The input packet is never modified.

Purpose-specific key types mean a WireGuard node key cannot be passed where a Disco key is expected. `borrowing` parameters neither consume nor implicitly copy the noncopyable keys. ``CryptoBox`` shares no API with DERP's box wrapper; sharing node-key and handshake-error types would couple discovery to the relay protocol.

## Precomputed shared keys

X25519 dominates a short box's cost: about 69 µs on Linux arm64 against about 1 µs for HSalsa20, XSalsa20 and Poly1305 together. A ``SharedKey`` holds the X25519 agreement between the local key pair and one peer's public key, so a caller that exchanges many boxes with the same peer computes it once. ``CryptoBox/seal(_:with:)`` and ``CryptoBox/open(_:with:)`` then derive the box key from it for each message. The boxes are byte-identical to the uncached forms: the same nonce gives the same packet.

- ``CryptoBox/open(_:with:)`` rejects a packet whose header names any sender other than the key's ``SharedKey/peer`` with ``CryptoError/authenticationFailed``, before any cipher work. A key cached for one peer therefore never opens another sender's box. Every other error is the same as ``CryptoBox/open(_:using:)``.
- `SharedKey` is noncopyable, and its secret is internal to this module: other modules can create, borrow and destroy one, but cannot copy it or read the agreement. It holds the existing `SharedSecret` owner, whose final owner erases Crypto's backing on Linux, so no new secret container exists.
- Building one accepts low-order peers, as the uncached boxes do (C2 below).
- Caching does not change what a successful open proves. Admission, freshness and transaction checks stay with the caller, which also decides when an entry must be destroyed.

The dataplane keeps one per configured peer Disco key, as Go caches `key.DiscoShared` per peer; see reference difference DX3 in the DataplaneNative article on authenticated Disco.

## Reference behavior

### C2: low-order sender keys

The Swift box primitive opens a box whose claimed sender is a low-order X25519 point, as the pinned reference boxes do. The `Keys` key-agreement article describes this primitive compatibility rule. The running peer database rejects low-order identities at admission (DX8).

A low-order public key, such as the point `u=1`, makes X25519 produce a predictable result regardless of the recipient's private key. Hashing that result into a box key does not restore sender authentication: anyone can seal a box that "comes from" a low-order key. So a successful open with a low-order sender proves nothing about who sent it.

- **Rust** `ts_disco_protocol` (tailscale-rs `b44db0da2dc2cc4becd58d1337e81267cf426e17`, unchanged at v0.7.1) and **Go** v1.90.0 `DiscoShared.Open` both open the retained forged packet. Go's Disco path uses `box.Precompute`, which has no low-order check; Go controlbase rejects all-zero results only in its own handshake (difference C1, which does not apply here).
- **Swift** follows both. The former libsodium backend rejected these keys; that historical result is retained as evidence, not as current behavior.

The forged packet was sealed with fixed test secret `01…01` to recipient `01 00…00`, and then the low-order point was substituted as the claimed sender. Recipient secret `02…02` opens it to the same Ping in both references. This reproduces acceptance by the primitive, not admission by a running node: a packet still has to pass the configured-peer, relay-origin and transaction checks, which acceptance does not bypass. Control, Noise and WireGuard keep their checked key agreement.

- `Tests/DiscoTests/Fixtures/LowOrderReference.swift` holds the forged packet, its provenance and both references' plaintext.
- `CryptoVectorTests` opens that packet, and seals to and opens from all seven published low-order points (`Fixtures/LowOrderPoints.swift`, from Go `x/crypto` v0.38.0) and their seven high-bit aliases.
- `Tests/DERPTests/Fixtures/NaClParityVectors.swift` checks the same fourteen senders against exact Rust and Go boxes, generated from tailscale-rs `0d41a6ff725c00c1b16c2f883e61f464243effc9` and Go tailscale.com v1.104.1.

```sh
python3 scripts/references/fixtures.py write disco-crypto
python3 scripts/references/fixtures.py write nacl-parity
```

### Packet layout and vectors

The wrapper and box match both references byte for byte. Rust marks packet state with `Packet<Encrypted>` and `Packet<Plaintext>` over packed, borrowed storage, builds a `SalsaBox` per operation, and encrypts in place; decryption checks the two-byte prefix and rejects nonzero versions. Swift returns new owned storage and applies Go's body and version rules after authentication (<doc:DiscoWire#Reference-behavior>). `Tests/DiscoTests/Fixtures/CryptoVectors.swift` holds 17 fixed-key packets that Rust and Go both produce and open; the same generator regenerates them from Go v1.90.0 through `Validation/Interop/GoDERP/historical.mod` with the historical `go1.25.3` toolchain.

## Validation

`WireTests` in `Tests/DiscoTests` runs Rust's three authenticated round trips. `CryptoTests` and `CryptoVectorTests` cover the vectors at eight alignments, both directions, a one-bit change at every wrapper byte, every truncation, appended bytes, wrong recipients, fresh nonces, Go-compatible body decoding and low-order acceptance. Fixtures are static text decoded at runtime.

```sh
scripts/validation-swift.py test --no-parallel --filter DiscoTests
scripts/checks/check-ownership.py disco-crypto
scripts/checks/check-key-erasure.sh
python3 scripts/interop/live.py run disco-crypto --binary PATH_TO_DiscoCryptoInterop
ASAN_OPTIONS=detect_leaks=0 python3 scripts/interop/live.py run disco-crypto --binary PATH_TO_ASAN_DiscoCryptoInterop
scripts/benchmarks/bench.py run disco-crypto NEW_CANDIDATE
```

The ownership probe checks that keys and a ``SharedKey`` can be borrowed, and that a key of the wrong purpose, an escaping decrypted view, a copied ``SharedKey`` and reading its secret from another module are rejected. The interop helper exchanges six messages over process pipes with a fresh Go `key.NewDisco` key, Go's actual `DiscoShared.Open` and `Seal` and `disco.Parse`: a padded Ping, IPv4 and IPv6 Pongs and empty and multi-endpoint CallMeMaybe messages. Both directions reject tampering and wrong recipients, and the helper confirms that Go accepts the low-order packet. It tests the crypto boundary, not live UDP or DERP exchange.
