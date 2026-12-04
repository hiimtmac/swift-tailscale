# Cryptographic building blocks

Learn what hashes, authentication codes, key agreement and encryption each contribute before following the tunnel handshake.

## Overview

Encrypted networking combines several tools that answer different questions. Does this message match the bytes the sender created? Did someone with a secret key authenticate it? Can two endpoints create a shared secret over an observed network? Can a packet be read or changed in transit? One primitive does not answer all of these questions.

### Five jobs, five mental models

| Tool | What it does | What it does not do by itself |
| --- | --- | --- |
| Cryptographic hash | Maps bytes of any length to a fixed-size digest; finding a changed input with the same digest should be computationally infeasible. | It does not hide the input or prove who sent it. |
| HMAC | Uses a shared secret key and a hash to authenticate bytes. A receiver with the key can check the tag. | It does not encrypt the message. |
| HKDF | Derives one or more purpose-specific keys from secret key material. | It does not turn a guessable password into a strong secret. |
| X25519 key agreement | Lets two parties combine their private key with the other party's public key to derive the same shared secret. | It does not identify the other party unless another protocol authenticates its public key. |
| AEAD encryption | Encrypts plaintext and authenticates the ciphertext and selected unencrypted context. | It does not decide whether an authenticated peer is allowed to reach an application. |

For example, a file digest can tell you that bytes changed only if you got the expected digest through a trusted channel. An HMAC supplies a shared-key check. Neither one hides the file. AEAD does hide its plaintext, but the key must first be established and associated with the right peer.

### How the tunnel establishes packet keys

The Noise handshake framework composes these jobs. Each endpoint has a long-term static key that represents its identity and creates a fresh ephemeral key for the current handshake. X25519 operations produce shared secrets. HKDF mixes those secrets into a chaining key and derives temporary encryption keys. A transcript hash records the ordered handshake messages, so an authentication tag covers the conversation both endpoints actually observed.

After the peers authenticate the handshake, a split operation derives separate send and receive keys. Each encrypted message uses a nonce that must not repeat under the same key. AEAD verifies the tag before the receiver accepts plaintext. An authenticated packet can still be rejected by the receiver's access policy; cryptographic identity is not an authorization rule.

This sequence is a useful mental model, not one universal packet format. Noise patterns choose different message order and key-mixing steps. WireGuard and TS2021 use distinct protocol roles and framing. The packet tunnel and the control connection therefore do not share one handshake or one identity key. See <doc:TunnelSecurity> for where each protocol sits in the network.

### Keep key agreement separate from identity

Suppose a client computes a shared secret with the public key it received in a message. The math can succeed even if an attacker substituted that public key. The client needs a trusted identity binding: for example, a configured server key or a peer key supplied by authenticated control state. Noise authenticates the static identities as part of its handshake. X25519 alone does not.

Likewise, a valid HMAC proves that a message was made by some holder of the shared key, but cannot distinguish two holders that share it. A public-key signature is a different construction. Tailscale's node-to-node packet tunnel uses its peer protocol and keys rather than treating a control-plane HMAC as peer authorization.

### The algorithms used in this project

The pinned Noise implementation uses BLAKE2s-256 for the transcript hash and for HMAC/HKDF. Its cipher state uses ChaCha20-Poly1305 AEAD, and key agreement uses X25519. BLAKE2s is a protocol choice: substituting SHA-256 would produce different transcript and derived-key bytes, even though both are cryptographic hashes.

The code is divided by job: `Sources/CryptoPrimitives/` contains the hash, HMAC and HKDF implementations; `Sources/Noise/` composes them into Noise state and handshake patterns; `Sources/Tunnel/` owns WireGuard messages, sessions, nonces and replay handling. The control Noise stream and the WireGuard packet tunnel use separate state and key-purpose wrappers.

### What the Swift implementation chooses

The pinned Swift Crypto release does not provide BLAKE2s. Its generic hash protocol also requires copyable state and a raw-pointer input adapter, which does not fit this project's checked `Span` interface. The project therefore implements only the fixed BLAKE2s-256 variant it needs. It stores the hasher's words and pending block in `InlineArray`, reads message words with checked `RawSpan` loads, and keeps the last full block until finalization so the algorithm can mark it correctly.

HMAC streams the inner and outer inputs separately; it does not build one concatenated temporary buffer. HKDF extracts one pseudorandom key, then expands successive HMAC blocks with a one-byte counter. The supported maximum is 255 blocks of 32 bytes, or 8,160 bytes. The Rust reference clones an HMAC template for each block; Swift constructs a new HMAC for each one. This keeps the concrete noncopyable types small and preserves bytes, but is not a claim that the Swift choice is faster.

Noise uses separate types for unkeyed hash state and keyed AEAD state. The unkeyed state can be cloned when the handshake protocol needs a retry branch; keyed state exposes consuming operations for one-use sealing/opening and finalization. Swift's compile-time key-purpose parameter keeps unrelated node, machine and discovery identities from being mixed accidentally. Rust uses explicit ownership and moves for the same single-owner boundaries.

### Advanced Swift features that protect state

The cryptographic state is mutable and secret-bearing, so the implementation uses several ownership features for concrete reasons:

- `~Copyable` prevents an in-progress state or session from being duplicated implicitly. `consuming` operations transfer it through one-use steps such as finalization or sealing.
- Generic key purposes tie a public key and private key to the same role at compile time. This prevents accidentally passing a discovery key where a node key is expected without adding a run-time tag check.
- `InlineArray` stores small fixed-size values, such as a 32-byte digest, in an owned value. `Span` and `MutableSpan` borrow packet bytes only while a synchronous operation reads or edits them.
- Typed errors such as `throws(AEADError)` preserve the exact failure cases that callers must handle. Authentication failure is different from a malformed length or an invalid key.

These features make ownership and call contracts visible to the compiler; they do not prove constant-time code generation or secure erasure. In particular, noncopyability prevents one class of accidental duplication but does not wipe registers, temporary values or caller-owned output. The maintainer record `Sources/CryptoPrimitives/CryptoPrimitives.docc/BLAKE2sFamily.md` retains exact references, fixture commands, historical measurements and security limits. `Sources/CryptoPrimitives/CryptoPrimitives.docc/ChaChaPolyAdapter.md` owns the separate persistent-key storage and cleanup boundary.

Previous: <doc:ControlPlane>. Next, <doc:CryptographicHandshakeWalkthrough> traces how the tools contribute to a handshake. Then read <doc:TunnelSecurity> to distinguish control protection from peer packet encryption.
