# X25519 key agreement

Derive a shared secret from a private key and a peer's public key, with one checked boundary for Noise and a separately named boundary for NaCl boxes.

## Overview

X25519 is a Diffie–Hellman agreement: Alice's private key with Bob's public key produces the same 32 bytes as Bob's private key with Alice's public key, and neither side ever sends that result. The output is raw key material. Callers feed it to a key derivation function, such as the BLAKE2s HKDF used by Noise or NaCl's HSalsa20, before encrypting anything.

Some public-key encodings are *low-order points*. Agreement with one of them produces all zeros for every private key, so the "shared secret" is predictable by anyone. Tailscale's protocols disagree on what to do with them, so this target offers two methods that differ only in that policy.

## Checked agreement

``PrivateKey/sharedSecret(with:)`` accepts only a peer key of the same purpose and returns a ``SharedSecret``. swift-crypto 5.1.2 throws for low-order peers on both backends (GHSA-rch3-xxjq-365j; its BoringSSL backend returned the all-zero result through 5.1.1). The method still ORs all 32 output bytes and throws ``KeyAgreementError/invalidPublicKey`` if the result is zero, so the rejection does not depend on the provider version. Any native failure maps to the same payload-free error. Noise uses this method for both Control and WireGuard handshakes.

The OR loop examines every byte without an early exit. It is a source-level property, not an audited constant-time comparison primitive.

## NaCl agreement

``PrivateKey/sharedSecretForNaCl(with:)`` exists only for the NaCl boxes that protect the DERP handshake and Disco messages. It accepts low-order peers and returns X25519's defined all-zero result for them, as both references do.

Since swift-crypto 5.1.2 both backends, Apple CryptoKit and BoringSSL on Linux, refuse that agreement. When native agreement fails *and* the peer is one of the fourteen low-order encodings, the method returns a ``SharedSecret`` whose storage is a payload-free marker that lends 32 zero bytes. Any other failure still throws. Through 5.1.1, BoringSSL returned the all-zero output directly and only Apple platforms took this fallback.

``PublicKey/isLowOrderX25519`` checks the seven published low-order u-coordinates after masking bit 255, which X25519 ignores; that covers all fourteen encodings. The private key is never exported for this path, and no peer-key cache is added. The checked method is unchanged and remains the only boundary for Control, Noise and WireGuard.

## Owning the shared secret

``SharedSecret`` is `~Copyable` and redacts its descriptions. Its native case owns swift-crypto's `SharedSecret`, which keeps the bytes in `SecureBytes` with final-owner cleanup on Linux; its low-order case holds no secret bytes.

``SharedSecret/withBytes(_:)`` lends a `Span<UInt8>` for one call and may return a noncopyable value with the closure's own typed error:

```swift
let shared = try local.privateKey.sharedSecret(with: remotePublicKey)
let kdf = shared.withBytes { bytes in
	HKDFBlake2s256(inputKeyMaterial: bytes)
}
```

Foundation's safe `withBytes` bridge, which supplies a `RawSpan`, requires a copyable result. The wrapper returns `Void` through it, stores the caller's result in a local optional and moves it out with `take()`, so no pointer or lifetime override is needed. The returned KDF owns its own state; the borrowed bytes do not outlive the call.

## Reference behavior

### C1: low-order keys in checked agreement

Swift rejects an all-zero agreement result in ``PrivateKey/sharedSecret(with:)``, because Go's control handshake rejects it and the native dependency would otherwise permit it.

- **Go** (tailscale v1.90.0): `control/controlbase/handshake.go` `MixDH` calls `curve25519.X25519`, which returns an error for low-order input.
- **Rust** (tailscale-rs v0.7.1): `crates/net/protocol/ts_noise/src/core.rs` uses x25519-dalek 3.0.0 (3.0.0-pre.6 at v0.6.1), which returns the all-zero result.
- **Followed:** Go. Difference ID **C1**. The scope is the checked agreement boundary used by Noise; it says nothing about other cryptographic operations.

`KeyAgreementTests` covers all seven low-order points from Go's `golang.org/x/crypto` v0.38.0 vectors (`Tests/KeysTests/Fixtures/GoLowOrderPoints.swift`), each with and without bit 255 set, and checks that masking that bit during agreement leaves the public identifier's bytes unchanged.

### NaCl low-order X25519 acceptance

``PrivateKey/sharedSecretForNaCl(with:)`` accepts low-order peers because both references do at the NaCl box layer:

- **Go** (tailscale v1.90.0) seals and opens these messages with `golang.org/x/crypto/nacl/box`; DiscoShared uses `box.Precompute`. Neither performs a low-order check.
- **Rust** `crypto_box` 0.9.1 `SalsaBox` (tailscale-rs v0.7.1) likewise accepts.
- **Followed:** both. This is the repository's bounded exception for NaCl low-order acceptance.

The exception is exactly the DERP handshake boxes and Disco packet boxes. A box that opens with a low-order sender proves nothing about possession of a private key, so admission still depends on other checks, all of which remain: Go's higher-level all-zero public-key sentinel in DiscoShared, and Swift's configured-peer, relay-origin and outstanding-transaction checks. Control, Noise and WireGuard keep the checked method above. The Disco-specific history, in which the former libsodium backend rejected these keys, is difference **C2** and belongs to the Disco target.

`NaClAgreementTests` accepts all fourteen encodings through the NaCl method, rejects them through the checked method, and confirms that only those fourteen select the all-zero fallback. Exact Rust and Go boxes, including all fourteen low-order senders, are in `Tests/DERPTests/Fixtures/NaClParityVectors.swift` (Rust `0d41a6ff`, Go tailscale.com v1.104.1; crypto_box is unchanged at v0.7.1). Regenerate them from the pinned references with:

```sh
python3 scripts/references/fixtures.py write nacl-parity
```

On macOS 27.2, CryptoKit rejects all fourteen encodings natively and the fallback makes the boxes match Go and Rust.

## Validation

```sh
scripts/validation-swift.py test --no-parallel --filter 'KeyAgreementTests|NaClAgreementTests'
scripts/checks/check-key-erasure.sh
```

The erasure check also rejects a wrong-purpose peer, copying a ``SharedSecret`` and escaping its byte span at compile time.
