# Packet buffers

Use SwiftNIO's `ByteBuffer` as native packet storage, with helpers that prepend headers and resize packets without exposing stale bytes.

## Overview

Native networking code needs a buffer it can retain cheaply, slice, grow at the front for headers and shrink at the back. The Rust reference has its own crate for this, `ts_packet`: an immutable `Packet` over reference-counted `Bytes`, and a mutable `PacketMut` over `BytesMut` whose disjoint splits share one allocation. Swift does not reimplement that. SwiftNIO's `ByteBuffer`, already an approved dependency and already the storage of ``LocalPacket`` and DERP frames, owns contiguous bytes, makes retained copies and slices cheap and protects value semantics with copy-on-write.

| Rust `ts_packet` | `ByteBuffer` |
| --- | --- |
| `Packet` (frozen, shared) | a `let` buffer; copies share storage |
| `PacketMut` clone (copies bytes) | a value copy, copied on first mutation |
| `freeze` | assign to a `let` |
| `split_to` / `split_off` (disjoint, no copy) | `readSlice` / `getSlice` plus a writer-index move; the first mutation of a slice copies it |

The last row is a real cost difference: Rust mutates a split in place, while a mutated NIO slice may allocate.

The pure `Wire` target stays independent of NIO and parses borrowed `Span`/`RawSpan` views. The tunnel keeps its own noncopyable ``/Tunnel/Packet`` with WireGuard framing room; ``UDPDriver`` copies into it once at the socket boundary.

## Helpers

`ByteBuffer+Packet.swift` adds three `package` operations. All of them treat the *readable* bytes as the packet, so they work on buffers whose reader index is not zero:

- `prependPacketZeroes(_:)` adds initialized zero bytes in front. It reuses consumed space before the reader index when there is enough; otherwise it grows the buffer and shifts the payload with NIO's overlap-safe `copyBytes(at:to:length:)`. That call's `try!` cannot fail: the source is exactly the old readable range and the length is nonnegative, which rules out both errors NIO documents.
- `prependPacketBytes(_:)` prepends a borrowed `RawSpan`, such as a header, valid only for the call.
- `resizePacket(to:)` keeps exactly that many readable bytes. Shrinking moves only the writer index; growing writes zeros, so bytes removed by an earlier shrink never reappear.

Every exposed byte is initialized and no raw pointer is used. Nothing promises pointer stability or Rust's growth factor.

## Borrowing bytes

A `Span` borrows memory without retaining it, so keep the owning buffer in a local variable while iterating its span. NIO's mutable `UInt8` span convenience is disabled upstream; use `mutableReadableBytesSpan` with the safe `MutableSpan<UInt8>(mutating:)` conversion in a local scope, and let that scope end before the next buffer operation so the exclusive borrow is released. Borrowed iteration uses `nextSpan(maxCount:)`, where an empty span means the end. Arithmetic ported from Rust's `wrapping_sub` uses `&-=`, which wraps modulo 256 instead of trapping.

## Reference behavior

The helpers follow `ts_packet` (tailscale-rs v0.7.1, `crates/utils/ts_packet/src/lib.rs`) for bytes, lengths and ordering. Capacity is the one adapted area: Rust's documentation examples assert exact capacities of 5, 3, 3 and 8 from its allocator, while NIO rounds reservations up to a power of two. The Swift tests keep the inputs, lengths and minimum-capacity guarantees and add growth beyond NIO's actual capacity instead of asserting Rust's numbers. Rust's `truncate` documentation says it removes *count* bytes, but its code and example keep *count* bytes; Swift follows the code. This is a storage choice, not a wire difference.

## Validation

`Tests/TunnelTests/PacketBufferTests.swift` keeps the four `ts_packet::tests` names (`test_packet_mut_hexdump`, `_iter`, `_iter_mut`, `_prepend`) and their exact 23-byte and five-byte sequences from `Tests/TunnelTests/Fixtures/PacketBufferCases.swift`. `PacketBufferDocumentationTests.swift` maps each of the seventeen Rustdoc examples to a named test. `PacketBufferSafetyTests.swift` covers retained copies, source destruction and reuse, both split edges, prepend across reader offsets, payload lengths and prefix sizes, zeroing after shrink and regrow, and independent concurrent mutation in a task group.

The hexdump strings are matched exactly. Other exact Rust `Debug` and `Display` strings are not part of Swift parity; protocol behavior, encoded bytes and typed errors are.

`scripts/benchmarks/bench.py run packet-buffer NEW_CANDIDATE` compares six storage kernels with the pinned `ts_packet`. Adding `--all routing-stage10-1-all` runs the full catalog against that accepted capture as well as the shared-main guard. The full run recorded three timing failures in existing workloads.
