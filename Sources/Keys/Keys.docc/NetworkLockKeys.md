# Network-lock keys

Hold Tailnet Lock keys as Ed25519 seeds while preserving Go's 64-byte private representation exactly, including inputs Go accepts without checking.

## Overview

Tailnet Lock lets nodes refuse peers whose keys were not signed by a trusted signing key. Those signing keys are *network-lock* keys. Unlike the node, machine and discovery keys, they are Ed25519 signing keys, not X25519 agreement keys, and Go stores their private half in 64 bytes: the 32-byte seed followed by the 32-byte public key.

``NetworkLockPrivateKey`` is a separate `~Copyable` wrapper around swift-crypto's `Curve25519.Signing.PrivateKey`, whose raw representation is only the seed. Its `RawBytes` is `InlineArray<64, UInt8>`, so a 32-byte import does not compile.

## Importing and exporting

| Initializer | Seed | Public half |
| --- | --- | --- |
| `init()` | Random | Derived by Crypto |
| `init(seed:)` | Supplied | Derived by Crypto |
| `init(bytes:)` | First 32 bytes | Last 32 bytes, stored as supplied |
| `init(text:)` | As `init(bytes:)`, from `nlpriv:` and 128 hex digits | |

Go's `NLPrivate` accepts any 64 bytes, including all zeros or a public half that does not match the seed, and its `Public()` returns the supplied last 32 bytes. The wrapper therefore keeps that public half as a separate nonsecret ``NetworkLockPublicKey`` while Crypto owns the seed. `copyBytes()`, text export, equality and `publicKey` all preserve both halves unchanged.

`withBytes(_:)` must present the combined 64 bytes, so it builds them in a small inline temporary for the duration of the call. Like every explicit export, that temporary is outside Crypto's erasure guarantee.

`signature(for:)` signs a message with the seed; the `TailnetLock` module uses it to certify this node's own replacement keys. An imported pair whose public half does not match the seed throws, because the verifier would check the signature against the public half and reject it. Go signs with such a pair and produces a signature nobody can verify.

## Reference behavior

Difference **K1**. Swift follows Go's algorithm and representation because Go is the wire authority and the two encodings are not interchangeable.

- **Go** (tailscale v1.90.0, `types/key/nl.go`): Ed25519; 64-byte private export, seed then public key; any 64 bytes import; `nlpriv:` text has 128 hex digits; a 32-byte private encoding is rejected.
- **Rust** (tailscale-rs v0.7.1): declares network-lock keys through the X25519 key-pair macro with a 32-byte private value, so `nlpriv:` has 64 digits.
- **Followed:** Go, including acceptance of inconsistent seed and public halves. Bounded to network-lock key storage and text.

The fixtures in `Tests/KeysTests/Fixtures/GoNetworkLock.swift` come from the pinned Go package and cover canonical, all-zero, repeated-byte and inconsistent representations. RFC 8032 vectors separately establish Ed25519 public-key derivation. `CryptoKeyTests` checks the imports, exports and public keys against them; `KeyTextTests` checks zero and inconsistent keys round-trip through text.

## Validation

Regenerate the deterministic raw fixtures with Go 1.25.3:

```sh
cd scripts/keys/go-fixtures
go run . > ../../../Tests/KeysTests/Fixtures/GoNetworkLock.swift
cd ../../..
swift format format --in-place Tests/KeysTests/Fixtures/GoNetworkLock.swift
```

```sh
scripts/validation-swift.py test --no-parallel --filter 'CryptoKeyTests|KeyTextTests'
```
