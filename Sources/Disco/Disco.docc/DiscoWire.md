# Disco messages

Read and write the Disco wrapper and its Ping, Pong and CallMeMaybe bodies without allocating, and decide which malformed or newer messages to accept.

## Overview

Two Tailscale nodes can usually exchange WireGuard packets through a DERP relay, but a direct UDP path is faster. *Disco* (discovery) messages find and test such paths:

- **Ping** asks a peer to answer on a candidate path. It carries a random transaction ID and the sender's claimed WireGuard node key.
- **Pong** answers a Ping, echoing its transaction ID and reporting the source address and port the Ping arrived from, so the sender learns how a NAT maps it.
- **CallMeMaybe**, sent through DERP, lists candidate endpoints that the receiver should probe, so both sides open their NATs at the same time.

Every message travels in an encrypted wrapper keyed by the nodes' *Disco* keys, which are separate from their WireGuard keys. This target parses and writes the bytes. <doc:DiscoCrypto> authenticates them; matching a sender to a configured peer, a Pong to an outstanding transaction, and a CallMeMaybe to a relay origin are the dataplane's responsibilities. Nothing in this article authenticates anything. The dataplane's packet classifier only hints that bytes look like Disco; decoding here is a separate validation boundary.

## The wrapper

| Bytes | Field |
| --- | --- |
| 0–5 | Magic `TS💬` (`54 53 f0 9f 92 ac`) |
| 6–37 | Sender's Disco public key |
| 38–61 | 24-byte nonce |
| 62–77 | 16-byte Poly1305 tag |
| 78… | Ciphertext of the plaintext message |

``Header/isDiscoMessage(_:)`` and ``Header`` need the first 62 bytes; ``Packet`` needs at least 78 and exposes the header, tag and ciphertext. A valid header establishes no identity, and ``Packet`` offers no way to read its ciphertext as plaintext. ``Packet/write(header:sealedBody:to:)`` prepends a header to bytes that are already sealed; it does no encryption.

## Plaintext messages

After decryption, a message is a type byte, a version byte and a body:

| Type | Body |
| --- | --- |
| `1`, Ping | 12-byte transaction ID, 32-byte node public key, optional padding |
| `2`, Pong | 12-byte transaction ID, 18-byte source endpoint |
| `3`, CallMeMaybe | Zero or more 18-byte endpoints |

``Plaintext`` requires the two prefix bytes and keeps unknown types inspectable through `rawType`. ``MessageType`` also names the six UDP-relay identifiers, `4`–`9`, but no bodies are implemented for them. ``Plaintext/ping()``, ``Plaintext/pong()`` and ``Plaintext/callMeMaybe()`` throw ``WireError/wrongMessageType`` for any other type, so one message can never be reinterpreted as another.

The receive rules are Go's, which accept older and newer senders:

- **Ping.** A body shorter than 12 bytes is ``WireError/tooShort``. With 12–43 bytes the node key is absent (all zero) and everything after the transaction ID is padding, even if it is nonzero. With at least 44 bytes the next 32 are the node key and the rest is padding, except that an all-zero key field also counts as absent, so all bytes after the transaction ID stay padding.
- **Pong.** The body needs at least 30 bytes; bytes after them are a newer sender's extension and are ignored.
- **CallMeMaybe.** A nonzero version, or a body that is not a whole number of endpoints, yields an *empty* list, never a usable prefix of the endpoints.
- The version byte is ignored for Ping and Pong.

## Writing

All writers emit version 0 and write into a caller-provided `OutputSpan`. Each checks that the whole message fits before writing anything, so ``WireError/insufficientCapacity(required:available:)`` leaves the existing contents and count unchanged. Size arithmetic for endpoint lists is overflow-checked (``WireError/sizeOverflow``).

- ``Ping/write(to:)`` always writes all 32 node-key bytes, even when they are zero, and preserves padding bytes exactly. A Ping received without a key, or with an all-zero key, therefore re-encodes with an explicit zero key before its padding: receiving and re-sending is not byte-for-byte idempotent.
- ``Pong/write(to:)`` writes exactly 32 bytes; ignored extensions are not re-emitted.
- ``CallMeMaybe/write(endpoints:to:)`` takes the endpoints explicitly.

## Endpoints

An ``Endpoint`` is 18 wire bytes: a 16-byte IPv6 address and a big-endian port. IPv4 addresses travel IPv4-mapped (`::ffff:a.b.c.d`); `address` unwraps only that form and reports every other address as IPv6. An endpoint also has a `scopeID` for local link-scoped sockets. It is never written, and decoded endpoints have scope zero, but it takes part in equality and hashing. Endpoints sort IPv4 before IPv6, then by address bytes, port and scope.

## Borrowed views

``Header``, ``Endpoint`` and ``Pong`` are small owned values whose fixed fields are `InlineArray`s. ``Packet``, ``Plaintext``, ``Ping`` and ``CallMeMaybe`` are `~Escapable` views of one source buffer, so inspecting a message needs no packet-sized allocation or array of endpoints.

An initializer marked `@_lifetime(copy bytes)` makes the returned view depend on the span it was given; it copies no storage. The compiler then rejects any use of the view after the buffer is gone:

```swift
let message = try Plaintext(bytes)   // depends on `bytes`
let ping = try message.ping()        // depends on `message`, so on `bytes`
let id = ping.transactionID          // an owned copy; may outlive `bytes`
let padding = ping.padding           // a borrowed Span; may not
```

The views are copyable, like those in `Wire`: copying a read-only view can neither mutate the source nor extend its lifetime. Reads use bounds-checked span indexing and unaligned big-endian loads, so no `unsafe` code is needed. Rust instead uses packed structs and `zerocopy` references, including dynamically sized Ping padding and endpoint tails.

## Compiler constraints

Two compiler failures shaped this design; neither is a runtime memory-safety finding, and neither justified weakening lifetime checking.

- Swift 6.4.1 failed LLVM verification (`llvm.memcpy` with an incorrect argument type) when the first fuzz harness captured decoded views and inline values inside throwing `withTemporaryAllocation` closures. The harness now constructs the views inside those closures.
- A noncopyable-view design failed the Embedded compiler's SemanticARCOpts and OSSACompleteLifetime passes, so the views are copyable. Embedded builds are no longer checked; a noncopyable redesign needs its own reason.

## Reference behavior

This is the repository's bounded exception for the Disco version, padding and malformed-body wire policy, difference **DI1**. Swift accepts what Go accepts, because older and newer Go nodes are the peers it must interoperate with, while writing exactly what Rust writes.

| Input | Rust | Go and Swift |
| --- | --- | --- |
| Ping body under 12 bytes | Reject | Reject |
| Ping body of 12–43 bytes | Reject | Transaction ID, absent key, the rest is padding |
| Ping body of at least 44 bytes | Fixed fields and any padding | Same, except an all-zero key is absent (Go v1.104.1) |
| Pong body over 30 bytes | Reject | Read 30 bytes, ignore the rest |
| Nonzero Ping or Pong version | Reject | Ignore the version |
| CallMeMaybe with a partial endpoint or nonzero version | Reject | Empty endpoint list |
| Unknown type | Structural data | Go's parser rejects it; Swift keeps Rust's structural view, with no typed accessor |

Encoding stays Rust's: version 0, and a Ping always carries 32 key bytes. The scope is these three bodies. Go's UDP-relay messages are not implemented, and authentication and transport-origin checks are separate.

Pins: Rust `ts_disco_protocol` at tailscale-rs v0.7.1 (unchanged since `b44db0da`, where the corpus was recorded); Go `tailscale.com/disco` v1.90.0 for the differential corpus, and v1.104.1 at `7f4efe814ff14b064eb080344389ceb9ea2d37ac` (`disco.parsePing`) for the all-zero-key rule.

- `Tests/DiscoTests/Fixtures/ReferenceCases.swift` loads 917 inputs with both references' results, 401 of which differ. Tests compare Swift with the Go column at eight alignments; the Rust column records the difference. The corpus is generated from Go v1.90.0 through `Validation/Interop/GoDERP/historical.mod` and stays reproducible at that version; the generator selects the historical `go1.25.3` toolchain for that module file. No corpus Ping of 44 bytes or more has an all-zero key field, so the later v1.104.1 rule changes no corpus expectation.
- `Tests/DiscoTests/UpstreamPingTests.swift` covers the v1.104.1 rule: zero tails, a nonzero byte at every key position, and nonzero padding after an absent key.
- `Tests/DiscoTests/Fixtures/GoGoldenCases.swift` holds Go's eight `TestMarshalAndParse` vectors, and `WireTests.swift` ports Rust's header, message and endpoint tests.

```sh
python3 scripts/references/fixtures.py write disco
```

## Validation

```sh
scripts/validation-swift.py test --no-parallel --filter DiscoTests
scripts/checks/check-ownership.py disco
scripts/fuzz-wire.sh --replay
scripts/benchmarks/bench.py run disco NEW_CANDIDATE
scripts/benchmarks/bench.py run disco-controls NEW_CANDIDATE
```

`check-ownership.py disco` compiles probes at `-Onone` and `-O`: valid reborrows and owned endpoints compile, while returning a view of local storage, mutating borrowed storage and storing an escaping view are rejected. The fuzzer's `ParserFuzz.disco` target checks wrapper boundaries, transaction and key bytes, endpoint byte order, the receive rules above, padding preservation and the canonical writers against independent byte arithmetic, seeded with all 917 corpus inputs. Because the fuzz oracle is shared, changes here also affect the `WireTests.ParserFuzzTests` and `TunnelTests.MessageFuzzTests` replays. The `--controls` capture measures the benchmark harness's own selector and checksum overhead.
