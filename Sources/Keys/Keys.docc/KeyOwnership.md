# Key ownership and secret storage

Keep each private key in native swift-crypto storage behind a move-only wrapper that records the key's purpose in its type and makes every copy explicit.

## Overview

A Tailscale node holds several key pairs, each with one job:

| Purpose | Algorithm | Used for |
| --- | --- | --- |
| Machine | X25519 | Identifying the device to the control server (Noise) |
| Node | X25519 | Identifying the node to peers (WireGuard) |
| Discovery | X25519 | Authenticating path-discovery (Disco) messages; regenerated every run |
| Network lock | Ed25519 | Tailnet Lock signing keys |
| Challenge, DERP server | — | Public keys of other parties only; the client never holds their private half |

A public key is 32 public bytes and can be copied freely. A private key is a secret: the program should not duplicate it silently, should not print it, and should let its storage be wiped when the last owner releases it. This target expresses those rules with Swift's type system rather than conventions.

## Purposes are types

``PublicKey`` and ``PrivateKey`` are generic over an empty purpose enum such as `Node` or `Disco`. `NodePublicKey`, `DiscoPrivateKey` and similar aliases name the common cases. A node key cannot be passed where a machine key is expected, and agreement only accepts a peer key of the same purpose.

`PrivateKey<Purpose>` requires ``KeyAgreementPurpose``. Machine, node and discovery conform; ``NetworkLock`` conforms only to ``PrivateKeyPurpose``, so `PrivateKey<NetworkLock>` does not compile. Network-lock keys use the separate Ed25519 wrapper ``NetworkLockPrivateKey``; see <doc:NetworkLockKeys>.

## Native storage, clones and exports

`PrivateKey` stores a `Curve25519.KeyAgreement.PrivateKey` from swift-crypto. The native type is copyable; the wrapper is `~Copyable`, so ordinary assignment moves it and only explicit operations add owners:

```swift
let key = try NodePrivateKey(bytes: input)
let first = key.withBytes { $0[0] }  // scoped, read-only access
let export = key.export()            // another owner of the same native key
var bytes = export.copyBytes()       // independent InlineArray<32, UInt8>
bytes[0] ^= 1                        // cannot affect the key or its clones
```

- `clone()`, `export()` and `Export.importKey()` create another owner of the same immutable native backing. They do not allocate an independent copy of the secret.
- `withBytes(_:)` lends a read-only `Span<UInt8>` to a nonescaping closure. The span cannot outlive the call, and the closure may return a noncopyable value and throw its own concrete error type.
- `copyBytes()` returns caller-owned bytes. The caller is responsible for them.
- The native `rawRepresentation` `Data` is never returned. Mutating it aliases the key's storage on the tested toolchains; see <doc:KeyOwnership#Retained-dependency-probe>.

``ExportableKey`` has an associated `RawBytes` type, so each key states its raw length at compile time: `InlineArray<32, UInt8>` for X25519 and `InlineArray<64, UInt8>` for network lock. ``Export`` preserves the right length without runtime type checks.

Import passes the fixed-size input straight to Crypto, which copies it into its own storage. Every 32-byte pattern is accepted and preserved, including zero and unclamped scalars; X25519's scalar clamping happens inside the curve operation, not by rewriting the stored key. Dependency failures become ``KeyImportError/invalidKeyMaterial``, so no dependency error text escapes.

The public key is read from Crypto's cached public result and copied once into the 32-byte identifier. Public identifiers are `InlineArray<32, UInt8>` values: equality compares four unaligned `UInt64` loads, ordering is lexicographic by byte, and import does not validate that the bytes are a curve point, as in the reference.

Private keys, pairs and state describe themselves with redacted text such as `privkey:[redacted]`. Only `key.export().description` produces private text; see <doc:KeyText>.

## What is erased, and what is not

On Linux, swift-crypto keeps private keys, shared secrets and symmetric keys in `SecureBytes`. Its final-owner destructor clears the whole allocation capacity through BoringSSL's `OPENSSL_cleanse` and then frees it. Erasure therefore happens when the last owner, whether the key, a clone, an export or a pair, is released, not when each wrapper is destroyed.

The guarantee covers only that native backing. It does not cover caller input, bytes returned by `copyBytes()`, private-key text, compiler temporaries or registers. ``NetworkLockPrivateKey`` builds its 64-byte Go representation in a small inline temporary for `withBytes(_:)`, which is outside the guarantee too. The internal `ZeroizeOnDrop` protocol is an audit marker for these types; the conformance alone proves nothing.

On Apple platforms Crypto re-exports CryptoKit. The Linux source and object evidence says nothing about CryptoKit's internal storage or destruction.

## Key pairs and node state

``KeyPair`` consumes a private key and caches its public identifier beside it. The two halves are immutable together, so the cached identifier cannot go stale. `privateKey` is a `borrow` accessor: reading it lends the stored key instead of copying or moving the noncopyable value.

```swift
let pair = NodeKeyPair(privateKey: NodePrivateKey()) // the key moves into the pair
let publicID = pair.publicKey                        // small copyable value
let snapshot = pair.export()                         // explicit additional owner
```

``NodeState`` holds the four runtime pairs. ``PersistState`` holds exports of the three long-lived ones: machine, network lock and node. Restoring `NodeState(persisted:)` generates a fresh discovery pair, as the reference's `ts_keys/src/keystate.rs` does; `NodeState.clone()` keeps the existing one. Both types are noncopyable aggregates with explicit `clone()`. Their file and JSON encoding lives in the `ControlNative` target's key file, not here.

## Reference behavior

Rust `ts_keys` (tailscale-rs v0.7.1) stores keys inline as `[u8; 32]`; clones copy the secret and `ZeroizeOnDrop` clears each copy. Swift instead shares one immutable native owner between explicit clones and relies on swift-crypto's final-owner cleanup. This is an ownership choice, not a wire difference: the bytes, purposes and state contents match. Network-lock keys follow Go instead of Rust; see <doc:NetworkLockKeys#Reference-behavior>.

## Retained dependency probe

swift-crypto's `rawRepresentation` returns `Data` that aliases the native private-key storage: mutating the returned bytes changes the key and a native copy of it. `CryptoProviderTests.nativeExportAliasing` in `Tests/KeysTests` keeps this provider defect visible. It was found with Crypto 4.5.2 on Linux arm64, reproduces with 5.0.1, and the 5.0.3 and reviewed upstream sources of that path are byte-identical. A later targeted review reproduced the pinned failure with passing project controls. The current pin, 5.1.1, keeps the cleanup files reviewed for 5.0.3; no provider fix has been identified. Apple CryptoKit on macOS 27.2 reproduces it in the test and in a standalone program.

On Linux and macOS the test wraps the key and its copy in two separate `withKnownIssue` scopes; other platforms assert independence normally. An unexpected pass in either scope must be reviewed before that scope is removed. The same suite checks native raw-import lengths and RFC 8032 Ed25519 signing. CryptoKit signs with randomized nonces, so on Apple platforms it checks that the signature verifies rather than its exact bytes.

The project's own exports are not affected, because they never hand out the native `Data`. `CryptoKeyTests` mutates every byte of an explicit export and checks the original, a clone, a retained export and the public key. That test cannot show the provider is fixed.

**Removal condition.** Identify a concrete provider or runtime candidate, run both native mutation assertions and the project export and clone controls on the affected Linux and relevant Apple runtimes, require the key and its copy to stay independent, keep the secure-storage, erasure and ownership checks, and adopt the exact reviewed pin through normal validation. A source change or passing project wrappers alone do not meet this condition.

```sh
scripts/validation-swift.py test --no-parallel --filter 'CryptoProviderTests|CryptoKeyTests'
```

## Validation

- `scripts/checks/check-key-erasure.sh` builds release, then on Linux checks the pinned Crypto revision, the full-capacity clearing in `SecureBytes`, that `SharedSecret` and `SymmetricKey` store `SecureBytes`, and that the optimized destructor calls `OPENSSL_cleanse` before deallocating while `OPENSSL_cleanse` keeps its store. Its compile probes reject a wrong purpose, the wrong algorithm, a 32-byte network-lock import, implicit copies of keys, secrets and state, escaping byte spans and implicit `Encodable` serialization. It inspects code generation; it does not read freed memory. Advance its revision guard only after reviewing a new Crypto release's cleanup path.
- `scripts/checks/check-ownership.py crypto` holds the matching ownership probes for the primitives that consume key material.
- `scripts/validation-swift.py test --no-parallel --filter KeysTests` runs the RFC 7748 and RFC 8032 vectors, Go fixtures, ownership and state tests.
