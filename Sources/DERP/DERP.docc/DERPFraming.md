# DERP frames

Split a relay byte stream into typed frames, and write frames without first joining their parts.

## Overview

DERP (Designated Encrypted Relay for Packets) is Tailscale's relay protocol. When two nodes cannot reach each other directly, each keeps a TLS connection to a DERP server, and the server forwards packets between them by public key. After an HTTP upgrade (see `DERPNative`), both directions of that connection are a sequence of *frames*:

| Bytes | Field | Notes |
| --- | --- | --- |
| 0 | Type | One byte, ``FrameType`` |
| 1–4 | Length | Big-endian `UInt32`; counts the body only, not this header |
| 5… | Body | `length` bytes, interpreted by the message type |

The framing layer treats every body as opaque bytes. The handshake (<doc:DERPHandshake>) and packet messages (<doc:DERPPackets>) interpret them. ``Codec`` is synchronous and owns no I/O: the caller appends received bytes to a NIO `ByteBuffer` and asks for complete frames.

## Frame types

``FrameType`` wraps the raw byte rather than being an enum, so a type byte this client does not know is still representable and can be skipped. An enum would have to reject such frames or carry an extra "unknown" case. The named constants are the sixteen types of the reference client:

| Value | Name | Value | Name |
| --- | --- | --- | --- |
| `0x01` | `serverKey` | `0x09` | `peerPresent` |
| `0x02` | `clientInfo` | `0x0a` | `forwardPacket` |
| `0x03` | `serverInfo` | `0x10` | `watchConns` |
| `0x04` | `sendPacket` | `0x11` | `closePeer` |
| `0x05` | `recvPacket` | `0x12` | `ping` |
| `0x06` | `keepAlive` | `0x13` | `pong` |
| `0x07` | `notePreferred` | `0x14` | `health` |
| `0x08` | `peerGone` | `0x15` | `restarting` |

## Decoding

``Codec/decode(from:atEOF:)`` returns at most one frame per call:

1. With fewer than five readable bytes it returns `nil`, or throws ``FrameError/incompleteFrame`` at EOF if any bytes remain.
2. It reads the header and rejects a length above ``Codec/maximumReceivedBodyLength`` (1 MiB) with ``FrameError/frameTooLarge(length:maximum:)`` *before* waiting for the body, so a hostile length cannot make the caller buffer it.
3. With an incomplete body it returns `nil`, or throws `incompleteFrame` at EOF.
4. Otherwise it consumes exactly the header and body and returns a ``RawFrame``.

Incomplete input and errors leave the reader index where it was. The codec has no accumulation buffer of its own; trailing bytes of the next frame stay in the caller's buffer for the next call.

Framing checks only lengths. A zero-length `ping` passes here; the packet layer checks that a ping carries its eight bytes.

## Encoding

``Codec/encode(type:body:extraPayload:to:)`` takes the body as two spans, for example a 32-byte destination key and a separate packet payload. It derives the header length from those spans, so a header cannot disagree with its body. It checks ``Codec/maximumSentBodyLength`` (10 MiB) before touching the output, reserves capacity once, then appends the header and both spans; no joined temporary body is built. Message-specific limits, such as the 64 KiB packet payload, are enforced by the layer that knows the message.

## Ownership

``RawFrame`` owns a `ByteBuffer` slice of the receive buffer and exposes its body as a borrowed `Span<UInt8>` through ``RawFrame/body``; the compiler stops that span from outliving the frame. The frame itself is `Sendable` and can be retained after the caller reuses its source buffer: NIO's storage is reference-counted and copy-on-write, so decoding copies no body bytes.

The tradeoff is memory: a small retained frame keeps its whole receive allocation alive, and mutating a source buffer that a frame still shares triggers NIO's copy-on-write. The header is read with bounds-checked `RawSpan` loads, including the unaligned big-endian length, so no `unsafe` code is needed.

## Reference behavior

Swift preserves unknown type bytes and uses Go's separate limits, because the Go client and server are the wire authority and a full-size packet must fit. This is reference difference **D1**.

| Concern | Rust (tailscale-rs v0.7.1) | Go (tailscale v1.90.0) | Swift |
| --- | --- | --- | --- |
| Unknown type byte | Rejected by framing; types are a closed enum | `ReadFrameHeader` accepts it; `Client.Recv` skips the frame | Preserved; the packet layer skips it |
| Received body limit | 65,536 bytes for every body | 1 MiB in `Client.Recv` | 1 MiB |
| Written body limit | 65,536 bytes | 10 MiB sanity limit in `WriteFrame` | 10 MiB |
| Packet payload limit | Only the body limit, so a 65,536-byte payload plus its 32-byte key (65,568 bytes) is rejected | `MaxPacketSize`, 65,536 bytes excluding the key | Go's, in ``PacketCodec`` |
| Partial input | Waits without consuming; one frame per call | — | As Rust |
| Encoding | Body and payload passed separately | — | As Rust; header length is derived |

Go is followed for types and limits; Rust's complete-frame consumption and separate-payload encoding are kept. The scope is framing only. Pins: Rust `crates/net/underlay/ts_derp/src/frame` at `850e4b73deeaff22d18c438ae6df59b71c592541` (unchanged since `d34658bb` apart from trace-only hexdump imports); Go `derp/derp.go` and `derp/derp_client.go` at `7122baac1bbeba3a40057326d56ae6f6eeb01a04`.

The pinned `ts_derp` crate has no tests to port, so the Swift tests are new. `Tests/DERPTests/Resources/DERPReferenceCases/derpReferenceCases.txt` holds 3,097 cases produced by the pinned Rust codec: 203 where the references agree, compared exactly, and 2,894 policy cases asserted against Go's rules. They cover all 256 type bytes, short headers, truncated bodies, trailing bytes, the 64 KiB and 1 MiB boundaries and `UInt32.max`. Rust also re-encodes every frame it accepts and checks the original bytes. The generator compiles the pinned Rust codec unchanged in a standalone reference executable, with `tokio-util` (its `codec` feature) and the other reference dependencies pinned in `Benchmarks/RustReference/Cargo.toml`; no Swift target builds or links it. Regenerate or check the corpus with:

```sh
python3 scripts/references/fixtures.py write derp
python3 scripts/references/fixtures.py check derp
```

## Validation

`CodecTests`, `CompatibilityTests` and `ReferenceTests` in `Tests/DERPTests` cover every header/body split, EOF handling, both limits, all type bytes, retained bodies and aliasing outputs, plus 2,048 random inputs and every split of a ping frame. The wire fuzzer checks the codec against independent byte arithmetic, reader-index and EOF behavior and re-encoding; it inspects at most 64 frames per input, so the 1 MiB and 10 MiB boundaries are left to the unit tests.

```sh
scripts/validation-swift.py test --no-parallel --filter DERPTests
scripts/fuzz-wire.sh --replay
scripts/benchmarks/bench.py run derp NEW_CANDIDATE
```
