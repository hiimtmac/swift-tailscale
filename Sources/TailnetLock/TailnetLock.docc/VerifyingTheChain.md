# Verifying the chain

How updates are decoded, ordered and trusted, and where Swift differs from Go.

## Decoding and hashing

A message's hash and signatures cover Go's re-encoding of the decoded message, not the bytes received. The decoder must therefore accept exactly what Go accepts and convert it the same way, including Go's treatment of null as a zero value and its distinction between an absent and an empty byte string. Unknown fields are dropped, so they do not affect the hash. Key metadata is compared as UTF-8 bytes, because Swift strings treat canonically equivalent spellings as equal.

## Forks

Two trusted keys can sign different updates with the same parent. Every node picks the same branch: the child with the most votes from distinct trusted keys, then a key removal, then the lowest hash. ``Authority/inform(_:)`` replays the chain from its oldest update, so a late branch can displace updates already applied. A rejected batch changes nothing.

## Node keys

A direct signature names a trusted key. When a node replaces its node key, it wraps the old signature in a rotation signed by its own network-lock key; a pre-signed auth key works the same way through a credential. The wrapped chain ends at a trusted key, and nesting is limited to 16 levels.

## Disabling the lock

A checkpoint stores values derived with Argon2i from the disablement secrets. Only someone who holds a secret can prove that the lock should be turned off, so the control server cannot disable it alone.

## Reference behavior

Followed: Go v1.106.3 `tka`. tailscale-rs v0.8.1 has only the wire types.

### TL1 Ed25519 verification

- **Go** checks signatures by trusted keys with ZIP215 rules (`ed25519consensus`) and rotation signatures with `crypto/ed25519`.
- **Swift** checks both with swift-crypto. Ordinary signatures verify identically. A trusted key's holder could craft one that ZIP215 accepts and swift-crypto rejects, which this node would then refuse.
- **Bound:** signature verification in this module. Remove the difference if swift-crypto offers ZIP215 verification.

## Validation

`scripts/tailnet-lock/go-fixtures` records Go's results for messages, signatures, chains and Argon2i, including damaged input:

```sh
cd scripts/tailnet-lock/go-fixtures
go run . > ../../../Tests/TailnetLockTests/Resources/GoReferenceCases/TailnetLock.txt
```

`GoFixtureTests` compares every row, `LockStateTests` ports Go's state tests, and the parser fuzz target decodes and re-encodes arbitrary bytes.
