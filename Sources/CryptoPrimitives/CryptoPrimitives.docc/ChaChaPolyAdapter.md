# ChaCha20-Poly1305

Encrypt and authenticate Noise and WireGuard messages in place through swift-crypto, publishing output only after the native operation succeeds.

## Overview

ChaCha20-Poly1305 (RFC 8439) is *authenticated encryption with associated data* (AEAD). ChaCha20 hides the plaintext; Poly1305 produces a 16-byte tag that detects any change to the ciphertext or to the associated data (AAD). AAD is authenticated but not encrypted, which suits handshake hashes and packet headers. A 12-byte nonce selects a distinct key stream and must never repeat under one key.

``ChaCha20Poly1305`` owns a 256-bit key in swift-crypto's `SymmetricKey`. Nonces are explicit arguments: the Noise and tunnel layers own counters, replay windows and rekeying, not this primitive. No nonce is prepended to the output, and the tag is returned separately, matching the protocols' wire layouts.

## Sealing and opening

```swift
let cipher = ChaCha20Poly1305(key: key)
let tag = try cipher.seal(nonce: nonce, authenticating: aad, inPlace: &message)
try cipher.open(nonce: nonce, authenticating: aad, inPlace: &message, tag: tag)
```

- ``ChaCha20Poly1305/seal(nonce:authenticating:inPlace:)`` replaces the plaintext with ciphertext and returns the tag.
- ``ChaCha20Poly1305/open(nonce:authenticating:inPlace:tag:)`` authenticates and then replaces the ciphertext with plaintext. A wrong key, nonce, AAD, tag or ciphertext throws ``AEADError/authenticationFailed`` and leaves the caller's bytes unchanged.
- Errors carry no payload; descriptions are redacted.

Each operation copies the message into scratch storage, runs swift-crypto's safe in-place span API on the scratch and copies the result back only on success. The native in-place API need not preserve its buffer on rejection, so the copy keeps failures atomic on every backend.

## Scratch storage and cleanup

The basic overloads use `withTemporaryAllocation`, which is stack storage for small messages and a heap allocation for larger ones. Transport packets exceed the stack limit, so ``ChaCha20Poly1305/seal(nonce:authenticating:inPlace:reusing:)`` and ``ChaCha20Poly1305/open(nonce:authenticating:inPlace:tag:reusing:)`` take a caller-owned `UniqueArray<UInt8>` that a transport session keeps between packets. It is cleared and emptied before every return, on success and on failure; its capacity stays allocated, zeroed, for the session's lifetime.

Scratch is cleared through the module's `NaClScratch` eraser, whose entry points are not inlined or optimized so the clearing stores survive; see <doc:NaClBoxes#Timing-and-cleanup-boundaries>. On Linux the key itself lives in `SecureBytes`, which swift-crypto wipes when the last owner releases it.

Neither mechanism covers caller input, compiler temporaries, registers, or the provider's internal cipher context: the inspected BoringSSL cleanup does not clear that context's inline cipher state.

## Accepted provider allocation

When associated data is present, each seal and open allocates one 592-byte object: swift-crypto's `CryptoBoringWrapper.AEADContext`, a final class around BoringSSL's `EVP_AEAD_CTX`, initialized from the key and freed after the call. swift-crypto does not export that type, so the allocation cannot be removed through the public API; reusing one context per key would need a provider change. Compared with the original Data-based adapter, the in-place API replaced 7 (open) or 21 (seal) smaller allocations per 32-byte operation with that one context and made short messages faster, but raised gross bytes per operation. The existing byte guards still report that increase; it is a deliberate tradeoff.

## Extended-nonce cookie decryption

WireGuard's cookie reply uses XChaCha20-Poly1305, which takes a 24-byte nonce. ``XChaCha20Poly1305`` implements only `open`, the receiver side Tailscale needs: HChaCha20 (draft-irtf-cfrg-xchacha, section 2.2) derives a subkey from the key and the first 16 nonce bytes, and the cookie is then opened with ``ChaCha20Poly1305`` using four zero bytes followed by the last eight nonce bytes.

## Reference behavior

tailscale-rs v0.7.1 `crates/net/protocol/ts_noise/src/core.rs` uses RustCrypto chacha20poly1305 0.10.1, which keeps its key inline, seals and opens borrowed mutable slices with detached tags, and clears keys through `ZeroizeOnDrop`. Swift produces the same bytes with the approved native provider; there is no wire difference.

## Validation

`ChaCha20Poly1305Tests` covers RFC 8439 section 2.8.2, the 60 RustCrypto differential cases in `Tests/CryptoPrimitivesTests/Fixtures/NativeAEADVectors.swift`, empty and block-boundary messages written into slices with sentinel bytes, and rejection after flipping every byte of the ciphertext, tag, nonce and AAD or using the wrong key, each leaving the input unchanged. The differential fixture's header names its generator, `native_crypto_vectors.rs` in `Benchmarks/RustReference/examples/`; that example is not currently in the checkout, so the fixture cannot be regenerated until it is restored.

Native ciphers, shared secrets and key state are excluded from Embedded builds; the partial Embedded probes do not cover them (a nonblocking Embedded support item).

```sh
scripts/validation-swift.py test --no-parallel --filter ChaCha20Poly1305Tests
scripts/checks/check-key-erasure.sh
scripts/checks/check-nacl-codegen.sh
```

`check-key-erasure.sh` confirms that the key is stored as `SymmetricKey` backed by `SecureBytes`; `check-nacl-codegen.sh` confirms both clearing calls in each reusing overload after optimization.
