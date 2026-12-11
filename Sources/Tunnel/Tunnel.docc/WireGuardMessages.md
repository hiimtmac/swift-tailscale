# WireGuard message formats

Decode and write the four WireGuard message layouts as owned values, without authenticating anything.

## Overview

WireGuard sends four kinds of UDP payload. A *handshake initiation* and a *handshake response* run the Noise key exchange; a *cookie reply* lets a busy responder ask the initiator to prove its address; *transport data* carries an encrypted IP packet. Each message starts with a one-byte type and three reserved bytes. A *session ID* (``SessionID``) is a 32-bit label the receiver chose so it can find the right keys without trying all of them; it is a routing hint, not a secret.

``Message`` is the structural layer only. A successful parse means the bytes have the right type and length; it does not verify a MAC, decrypt anything or check replay. Those happen in <doc:WireGuardHandshake>, <doc:TransportSessions> and the receive gate in <doc:TunnelEndpoint#Receive-gate>.

## Layouts

All IDs and the transport counter are little-endian. Fixed-size messages must match their length exactly; transport data needs at least its 16-byte header.

| Message | Type | Bytes | Fields after type and reserved bytes |
| --- | ---: | ---: | --- |
| ``HandshakeInitiation`` | 1 | 148, exact | sender ID (4), Noise (108), MAC1 (16), MAC2 (16) |
| ``HandshakeResponse`` | 2 | 92, exact | sender ID (4), receiver ID (4), Noise (48), MAC1 (16), MAC2 (16) |
| ``CookieReply`` | 3 | 64, exact | receiver ID (4), nonce (24), sealed cookie (32) |
| ``TransportDataHeader`` | 4 | 16, minimum | receiver ID (4), counter (8) |

The Noise fields are opaque here. In an initiation they hold the initiator's ephemeral public key, its encrypted static key and an encrypted timestamp; in a response, the responder's ephemeral key and an encrypted empty payload.

For transport data, ``Message`` returns only the header. The ciphertext and its 16-byte authentication tag stay in the caller's buffer at offset 16. A header with no tag still parses; it is not a valid packet.

## Parsing and writing

``Message/init(_:)`` borrows a `Span<UInt8>`, checks the type byte and length, then copies the fixed fields into `InlineArray` storage with bounds-checked `RawSpan` loads. It throws a ``MessageError``: `empty`, `invalidType`, or `invalidLength`, whose `expected` is a minimum for transport and exact otherwise. No `unsafe` code is involved.

``Message/write(to:)`` appends the wire form to an `OutputSpan<UInt8>`. It checks the free capacity first, so a too-small output is left unchanged and `insufficientCapacity` is thrown. Every integer is written byte by byte; the code never assumes Swift's in-memory layout matches the wire. The type byte comes from the enum case, so a response body cannot be written with an initiation type. Default initializers zero the reserved bytes and opaque fields.

## Ownership

The Rust reference (`ts_tunnel/src/messages.rs`) lends `zerocopy` references into the receive buffer, tied to its lifetime. Swift copies instead: the largest message is 148 bytes, and an owned value can be stored, mutated and sent between tasks without keeping the receive buffer alive. Mutating a field changes only the value until it is written out. Transport copies 16 bytes no matter how long the payload is. These values hold ciphertext, not keys, so copying them duplicates no secret, and they are ordinary copyable values.

## Reserved bytes

The parser preserves the three reserved bytes, nonzero or not, and writes them back unchanged, as Rust's parser and Go's `unmarshal` routines do. This keeps the parser usable for inspecting malformed packets. It is not the receive policy: ``Endpoint`` drops any message whose reserved bytes are nonzero and any transport message shorter than header plus tag, as Go's dispatcher does. That gate is reference difference W3, described in <doc:TunnelEndpoint#Reference-behavior>. The one exception is the hybrid handshake's retry mark, the high bit of the last reserved byte, accepted on initiations and responses (W10, <doc:HybridHandshake#Retries>). The hybrid 1,348- and 1,196-byte handshake sizes parse as their own ``Message`` cases.

The layouts follow tailscale-rs v0.7.1 (`crates/net/protocol/ts_tunnel/src/messages.rs`). The Go comparison is `tailscale/wireguard-go` `v0.0.0-20260904160635-24b5b6917431`, `device/noise-protocol.go` (the `unmarshal` methods, which also ignore the type) and `device/receive.go` (the dispatcher).

## Validation

The pinned `messages.rs` has no unit tests, so the suites in `Tests/TunnelTests/MessageTests.swift` are contract tests: every type byte against many lengths, every field offset, integer boundaries, all eight alignments and capacity failures. `MessageDifferentialTests.swift` checks 2,632 cases produced by compiling the unmodified Rust source; both its immutable and mutable parsers must agree before a case is emitted. The fixtures are static text decoded at runtime, and their header names the source commit and its BSD-3-Clause license. The Rust tooling is a separate process; no Swift target builds or links it. Regenerate and compare them with:

```sh
python3 scripts/references/fixtures.py check message
```

The wire fuzzer exercises ``Message`` at eight alignments with an independent size and type predicate, and re-serializes every accepted message:

```sh
scripts/fuzz-wire.sh --time 60
scripts/fuzz-wire.sh --coverage
```

`scripts/benchmarks/bench.py run messages NEW_CANDIDATE` compares parsing and writing with the pinned Rust parser.

## Topics

### Messages

- ``Message``
- ``MessageType``
- ``MessageError``
- ``SessionID``

### Layouts

- ``HandshakeInitiation``
- ``HandshakeResponse``
- ``CookieReply``
- ``TransportDataHeader``
