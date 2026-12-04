// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// Packet operations on the existing native transport storage. All offsets are
/// relative to the readable bytes; retained copies and slices keep NIO's value semantics.
extension ByteBuffer {
	/// Prepend initialized zero bytes, reusing consumed prefix space when possible.
	/// A retained copy remains unchanged through NIO's copy-on-write boundary.
	package mutating func prependPacketZeroes(_ count: Int) {
		precondition(count >= 0)
		guard count != 0 else { return }
		if readerIndex >= count {
			let start = readerIndex - count
			setRepeatingByte(0, count: count, at: start)
			moveReaderIndex(to: start)
		} else {
			let start = readerIndex
			let length = readableBytes
			writeRepeatingByte(0, count: count)
			// The source is exactly the old readable range, still readable after
			// appending. NIO permits overlap; neither of its copy errors is possible.
			try! copyBytes(at: start, to: start + count, length: length)
			setRepeatingByte(0, count: count, at: start)
		}
	}

	/// Prepend a borrowed header. The source must remain valid for this call only.
	package mutating func prependPacketBytes(_ bytes: RawSpan) {
		guard !bytes.isEmpty else { return }
		prependPacketZeroes(bytes.byteCount)
		setBytes(bytes, at: readerIndex)
	}

	/// Keep exactly this many readable bytes, filling any added tail with zeros.
	/// Shrinking followed by growing must never reveal the removed bytes.
	package mutating func resizePacket(to count: Int) {
		precondition(count >= 0)
		if count > readableBytes {
			writeRepeatingByte(0, count: count - readableBytes)
		} else {
			moveWriterIndex(to: readerIndex + count)
		}
	}
}
