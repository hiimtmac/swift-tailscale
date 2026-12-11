# NaCl boxes

Seal and open the NaCl `crypto_box` messages that the DERP handshake and Disco use, in safe Swift with protected scratch cleanup.

## Overview

A NaCl *box* encrypts and authenticates a message between two X25519 key holders. Tailscale uses boxes for two kinds of control traffic:

- the DERP handshake, where the client seals its client information to the relay server's key and opens the server's reply (repeated on every reconnect), and
- Disco Ping, Pong and CallMeMaybe messages, which travel over UDP or DERP between peers during path discovery.

Boxes do not protect ordinary payload traffic. Packets, including those relayed through DERP, are WireGuard messages encrypted with ChaCha20-Poly1305; DERP does not add a box per relayed packet. Box work therefore scales with handshakes, active peers, candidate endpoints and incoming discovery messages, not with bytes transferred.

The construction is fixed: X25519, HSalsa20, XSalsa20 with 20 rounds and Poly1305, with a 24-byte nonce and the 16-byte tag *before* the ciphertext. ChaCha20-Poly1305 and XChaCha20-Poly1305 cannot substitute for it. This target implements nothing else from NaCl or libsodium: no anonymous sealed boxes, signing, reduced-round Salsa or streaming API. swift-crypto has no XSalsa20, secretbox or standalone Poly1305, so the symmetric parts are implemented here; X25519 agreement stays with swift-crypto through the `Keys` target.

No new package is added. The maintained alternatives were unsuitable for this bounded replacement: Swift-Sodium keeps the libsodium backend being removed, HACL Packages and TweetNaCl would add a new C and unsafe integration, and Monocypher's XChaCha construction is incompatible.

## Construction

| Step | Input | Output |
| --- | --- | --- |
| Agreement | Own private key, peer public key | 32-byte X25519 result (`Keys`) |
| Box key | HSalsa20(result, 16 zero bytes) | 32-byte box key |
| Message subkey | HSalsa20(box key, nonce bytes 0–15) | 32-byte subkey |
| Key stream | Salsa20/20(subkey, nonce bytes 16–23, 64-bit block counter) | 64 bytes per block |
| MAC key | Key-stream bytes 0–31 of block 0 | One-time Poly1305 key |
| Encryption | Message XOR key stream from byte 32 of block 0 onward | Ciphertext |
| Tag | Poly1305(MAC key, ciphertext), no AEAD padding | 16 bytes |

The box is `tag || ciphertext`, 16 bytes longer than the message. The nonce travels separately in each protocol's own framing.

## Using the API

``SalsaBox`` takes the raw agreement result as a borrowed span, derives the box key and calls ``XSalsa20Poly1305``. The DERP and Disco adapters obtain the result from `sharedSecretForNaCl(with:)` and lend its bytes for one call:

```swift
let shared = try key.sharedSecretForNaCl(with: peer)
let box = shared.withBytes { SalsaBox.seal(message, sharedSecret: $0, nonce: nonce) }
```

- ``SalsaBox/nonce()`` makes three full-width draws from `SystemRandomNumberGenerator`, the platform's cryptographic generator, and uses all 192 bits. There is no shared counter or global random state. Explicit nonces remain for fixtures and callers that guarantee uniqueness.
- `open` verifies the complete tag before allocating or producing any plaintext. A failed tag, or a box shorter than 16 bytes, throws ``AEADError/authenticationFailed``.
- The only allocation is the returned output array. Adapters keep their existing return types, errors and input-preservation behavior.

## Data layout and ownership

The types are stateless enums. Salsa20 state, derived keys and Poly1305 limbs are local `InlineArray` values; `Span` and `MutableSpan` bound every byte access. There is no private-key export and no bridging array holding a secret.

Each message prepares its Salsa20 key and nonce state once and updates only the block counter for each 64-byte block; the message owns that state and clears it at the end. Per block, the encryption loop takes equal-sized borrowed views of input, output and key stream, which lets the optimizer remove repeated bounds checks without unchecked indexing. Poly1305 reuses one product buffer that each block fully overwrites.

Rust's `SalsaBox` precomputes the box key per box object, and its Disco wrapper builds a new one for every packet. These primitives cache nothing: they derive the box key for every message from a borrowed agreement result, so no derived key outlives the call. Disco's `SharedKey` (reference difference DX3) caches the X25519 agreement per configured peer, as Go does, in the existing erasing `SharedSecret` owner; HSalsa20 still runs for each message.

The quarter-rounds are scalar. A `SIMD4<UInt32>` version was measured roughly three times slower on Linux arm64 and discarded; that result reflects the code the compiler emitted for that attempt, not a general limit of SIMD in Swift.

## Timing and cleanup boundaries

Salsa20 uses wrapping 32-bit addition, rotation and XOR. Poly1305 follows RustCrypto's portable backend: five 26-bit limbs held in `UInt64` with products below 2^57. Wrapping arithmetic avoids secret-dependent overflow traps, final reduction selects with a mask, and tag comparison ORs the differences of all 16 bytes. Loop bounds and addresses depend only on public lengths and counters.

These are source properties. They are not by themselves a portable constant-time guarantee: review the optimized IR or assembly for branches, indexed access, overflow checks and the tag comparison after compiler changes.

Derived keys, key stream, Poly1305 multipliers and accumulators, and arithmetic work buffers are cleared with `defer` on success and on authentication failure. `NaClScratch` has `@inline(never) @_optimize(none)` entry points for byte, 32-bit and 64-bit spans that call ordinarily optimized clearing loops, so the optimizer cannot delete the stores and each loop still compiles to one full-length `memset` without allocations. This covers addressable storage only, not compiler-created copies or registers. No `ZeroizeOnDrop` marker is added to these transient values. Private keys and agreement results keep swift-crypto's own final-owner cleanup.

## Platforms

No platform links Swift-Sodium or libsodium. On Apple platforms, swift-crypto's agreement is CryptoKit, so Linux evidence does not establish Apple timing, access patterns or cleanup. CryptoKit rejects low-order peers natively, as swift-crypto's BoringSSL backend does since 5.1.2; the `Keys` target supplies X25519's defined all-zero result for exactly those encodings so boxes still match Go and Rust. Run the fourteen-encoding acceptance and isolation tests on each Apple platform; Linux evidence does not substitute for them.

## Reference behavior

The symmetric code is checked against RustCrypto's portable crates as selected by tailscale-rs: salsa20 0.10.2, poly1305 0.8.0 and crypto_secretbox 0.1.1. They are algorithm and test references, not a linked backend or an inherited audit. Output is byte-identical to Rust and Go for every tested box.

- **Low-order senders.** The Swift primitive and the pinned historical boxes accept low-order X25519 keys. DERP and Disco runtime admission reject such keys before agreement (D17, DX8). The `Keys` target's key-agreement article describes the primitive compatibility rule, and C2 records the Disco box fixtures.
- **Empty boxes.** Go's raw box opens empty and one-byte messages; Rust's Disco packet wrapper reports `TooShort`. The raw Swift box accepts them, as DERP does; Disco keeps its own two-byte prefix requirement.

## Measured cost

Complete short boxes are 39–46% slower than the former libsodium backend while making roughly 49–75% fewer allocations, and the direct Disco and DERP timing guards fail. The dominant cost is swift-crypto's X25519 agreement: about 69 µs per call on Linux arm64 against Rust's 49 µs, while a 78-byte symmetric open costs about 0.9 µs. Large symmetric operations are within about 9% of Rust. Inspection found the release BoringSSL build uses `-Os` without `NDEBUG`, keeping field-element assertion loops, and generic Fiat arithmetic on ARM64; these are leads, not measured fixes. A swift-crypto fork has not been pursued.

Random nonces cost about 0.6 µs more than Rust's, with no allocation: the standard library makes a separate 8-byte system-randomness request per draw and offers no safe bulk fill. All 192 bits are kept, with no shared RNG cache.

The small-box regression, roughly 20–22 µs per operation on the measured host, does not predict a matching application-throughput loss, because payload traffic uses WireGuard's ChaCha20-Poly1305 path. Application-wide CPU and power impact has not been measured; large discovery populations or bursts can still make the cost visible. The regression remains open performance work.

## Validation

The primitive suites keep RustCrypto's applicable Salsa20, XSalsa20, Poly1305 and secretbox test names, Poly1305 donna accumulation over lengths 0 to 255, and secretbox cases for empty, partial and multiple blocks up to 65,536 bytes, eight alignments, every tag bit and every short-box length. Because the keys, primitives and boxes are shared, also run their DERP, Disco, Noise, Tunnel, Control, Transport, Dataplane and Netstack consumers when changing them.

```sh
nacl_scope='KeysTests|CryptoPrimitivesTests|NoiseTests|TunnelTests|DERPTests|DiscoTests|ControlTests|TransportTests|DataplaneTests|NetstackTests|WireTests.ParserFuzzTests'
scripts/validation-swift.py test --no-parallel -c release --filter "$nacl_scope"
scripts/validation-swift.py test --no-parallel --disable-xctest --sanitize address --filter "$nacl_scope"
python3 scripts/test-tsan.py --filter "$nacl_scope"
scripts/checks/check-key-erasure.sh
scripts/checks/check-ownership.py crypto
scripts/checks/check-nacl-codegen.sh
scripts/checks/check-ownership.py disco-crypto
scripts/checks/check-ownership.py disco
scripts/checks/check-ownership.py derp
python3 scripts/references/fixtures.py write nacl-parity
scripts/fuzz-wire.sh --replay
scripts/fuzz-wire.sh --time 180
```

- `check-nacl-codegen.sh` runs after the release build. For ordinary and consumer optimization it requires the three protected erasers and their single outlined entry, 21 production cleanup calls (Salsa20 2, SalsaBox 3, Poly1305 6, XSalsa20Poly1305 10), exact 16-word, 32-byte and 64-byte clearing sizes on both outcomes, and full-tag comparison before plaintext. Counts do not prove constant time; review the saved IR and assembly as well.
- `fixtures.py write nacl-parity` regenerates `Tests/DERPTests/Fixtures/NaClParityVectors.swift`: 36 exact Rust and Go boxes, 22 ordinary lengths and the fourteen low-order senders.
- Initializing the saved fuzz corpus takes about 105 seconds, so a shorter campaign only replays it. Use at least 180 seconds and confirm the log shows mutations after initialization before reporting fresh fuzzing coverage.
- Live checks: `python3 scripts/interop/live.py run disco-crypto --binary PATH_TO_DiscoCryptoInterop` exchanges fresh-key boxes with Go's DiscoShared; `scripts/interop/live.py run derp --binary PATH_TO_DERPInterop` runs a stock Go DERP server; `python3 scripts/interop/live.py run disco-exchange --skip-build` and its `--discovery` mode exercise UDP and DERP peers, with `--asan` or `--tsan` selecting instrumented builds. AddressSanitizer interop executables use `ASAN_OPTIONS=detect_leaks=0`.
- Benchmarks: `scripts/benchmarks/bench.py run disco-crypto NAME`, `scripts/benchmarks/bench.py run derp-handshake NAME` and the diagnostic `scripts/benchmarks/bench.py run nacl-components NAME`, which separates agreement, nonce generation and symmetric work. Compare against the retained libsodium captures `nacl-12-1-sodium-disco` and `nacl-12-1-sodium-derp` with `scripts/benchmarks/bench.py guard`, using new unused capture names. Repeat a capture only for a new source change or a separately specified investigation, never to obtain a pass.

### Discovery interop ordering

The Go DERP server schedules Disco packets and ordinary packets from separate queues in randomized order, so the interop peer's plain-text `done` marker does not fence the Disco messages sent before it. The first debug discovery run with the new backend failed for exactly this reason: the Go peer saw three CallMeMaybe messages before `done`, and a later diagnostic run authenticated the fourth just after it. That failure is retained, not relabeled. The Go side of the discovery harness therefore waits for both completion and at least four authenticated CallMeMaybe messages, keeping its timeout and peer and endpoint checks. Nine deterministic Go cases cover both arrival orders, completion first, missing completion or generation, bad authentication, wrong endpoint or message and wrong peer; the interop runner executes them.
