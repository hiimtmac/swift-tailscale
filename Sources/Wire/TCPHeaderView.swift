// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow of a TCP header, including uninterpreted options.
///
/// Construction checks the minimum size, data offset, and available header
/// bytes, in that order. It does not validate flags, options, or the checksum.
@usableFromInline package struct TCPHeaderView: ~Escapable {
	@usableFromInline let storage: Span<UInt8>

	@_lifetime(copy bytes)
	@inlinable
	package init(_ bytes: Span<UInt8>) throws(TCPHeaderError) {
		guard bytes.count >= 20 else {
			throw .truncated(required: 20, actual: bytes.count)
		}
		let offset = bytes[12] >> 4
		guard offset >= 5 else { throw .dataOffsetTooSmall(offset) }
		let length = Int(offset) * 4
		guard bytes.count >= length else {
			throw .truncated(required: length, actual: bytes.count)
		}
		storage = bytes.extracting(..<length)
	}

	package var bytes: Span<UInt8> {
		@_lifetime(copy self)
		get { storage }
	}
	@inlinable
	package var headerLength: Int { storage.count }
	@inlinable
	package var sourcePort: UInt16 {
		storage.bytes.load(fromByteOffset: 0, as: UInt16.self).bigEndian
	}
	@inlinable
	package var destinationPort: UInt16 {
		storage.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian
	}
	@inlinable
	package var sequenceNumber: UInt32 {
		storage.bytes.load(fromByteOffset: 4, as: UInt32.self).bigEndian
	}
	@inlinable
	package var acknowledgmentNumber: UInt32 {
		storage.bytes.load(fromByteOffset: 8, as: UInt32.self).bigEndian
	}
	/// Header length in four-byte words (5...15), locating the first payload byte.
	@inlinable
	package var dataOffset: UInt8 { storage[12] >> 4 }
	/// The historical ECN nonce bit, preserved as exposed by the reference.
	@inlinable
	package var ns: Bool { storage[12] & 1 != 0 }
	/// No more data from the sender.
	@inlinable
	package var fin: Bool { storage[13] & 1 != 0 }
	/// Synchronize sequence numbers when opening a connection.
	@inlinable
	package var syn: Bool { storage[13] & 2 != 0 }
	/// Reset the connection.
	@inlinable
	package var rst: Bool { storage[13] & 4 != 0 }
	/// Request prompt delivery of buffered data.
	@inlinable
	package var psh: Bool { storage[13] & 8 != 0 }
	/// The acknowledgment number is significant.
	@inlinable
	package var ack: Bool { storage[13] & 16 != 0 }
	/// The urgent pointer is significant.
	@inlinable
	package var urg: Bool { storage[13] & 32 != 0 }
	/// Explicit Congestion Notification echo.
	@inlinable
	package var ece: Bool { storage[13] & 64 != 0 }
	/// Congestion window reduced.
	@inlinable
	package var cwr: Bool { storage[13] & 128 != 0 }
	@inlinable
	package var windowSize: UInt16 {
		storage.bytes.load(fromByteOffset: 14, as: UInt16.self).bigEndian
	}
	@inlinable
	package var checksum: UInt16 {
		storage.bytes.load(fromByteOffset: 16, as: UInt16.self).bigEndian
	}
	@inlinable
	package var urgentPointer: UInt16 {
		storage.bytes.load(fromByteOffset: 18, as: UInt16.self).bigEndian
	}
	@inlinable
	package var options: Span<UInt8> {
		@_lifetime(copy self)
		get { storage.extracting(20...) }
	}

	/// Decode options on demand, bounded by the header rather than the payload.
	@_lifetime(copy self)
	package func optionsIterator() -> TCPOptionsIterator {
		TCPOptionsIterator(options)
	}
}
