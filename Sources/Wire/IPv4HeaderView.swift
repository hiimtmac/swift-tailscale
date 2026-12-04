// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow of an IPv4 header, including its uninterpreted options.
///
/// Construction checks the version, IHL, and available header bytes. It does
/// not validate the checksum, options, total length, or presence of a payload.
/// Those are distinct packet-processing steps; this view can read a header
/// from a truncated packet or an ICMP quotation without owning the packet.
@usableFromInline package struct IPv4HeaderView: ~Escapable {
	// Cross-module field readers retain checked loads and borrowed storage.
	// Four forced helpers remove measured calls (ipv4.fields took 1.7 times as long).
	@usableFromInline let storage: Span<UInt8>

	/// Retains only the header bytes. The view inherits the input's lifetime.
	@_lifetime(copy bytes)
	@inlinable
	package init(_ bytes: Span<UInt8>) throws(IPv4HeaderError) {
		guard bytes.count >= 20 else {
			throw .truncated(required: 20, actual: bytes.count)
		}
		let version = bytes[0] >> 4
		guard version == 4 else { throw .unexpectedVersion(version) }
		let ihl = bytes[0] & 15
		guard ihl >= 5 else { throw .invalidHeaderLength(ihl) }
		let length = Int(ihl) * 4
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
	package var version: UInt8 { storage[0] >> 4 }
	/// Internet Header Length, measured in four-byte words (5...15).
	@inlinable
	package var ihl: UInt8 { storage[0] & 15 }
	@inlinable
	package var headerLength: Int { storage.count }
	/// Differentiated Services Code Point: the six traffic-class bits.
	@inlinable
	package var dscp: UInt8 { storage[1] >> 2 }
	/// Explicit Congestion Notification: the two congestion-signalling bits.
	@inlinable
	package var ecn: UInt8 { storage[1] & 3 }
	@inlinable
	package var totalLength: UInt16 {
		storage.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian
	}
	@inlinable
	package var identification: UInt16 {
		storage.bytes.load(fromByteOffset: 4, as: UInt16.self).bigEndian
	}
	@inlinable
	package var dontFragment: Bool { storage[6] & 0x40 != 0 }
	@inlinable
	package var moreFragments: Bool { storage[6] & 0x20 != 0 }
	/// Offset in eight-byte units, without any of the three flag bits.
	@inlinable
	package var fragmentOffset: UInt16 {
		storage.bytes.load(fromByteOffset: 6, as: UInt16.self).bigEndian & 0x1fff
	}
	@inlinable
	package var timeToLive: UInt8 { storage[8] }
	@inlinable
	package var protocolNumber: UInt8 { storage[9] }
	@inlinable
	package var headerChecksum: UInt16 {
		storage.bytes.load(fromByteOffset: 10, as: UInt16.self).bigEndian
	}
	// Four-byte owned addresses are useful independently of the packet's lifetime.
	@inline(always)
	package var source: InlineArray<4, UInt8> { InlineArray { storage[12 + $0] } }
	@inline(always)
	package var destination: InlineArray<4, UInt8> { InlineArray { storage[16 + $0] } }
	@inlinable
	package var options: Span<UInt8> {
		@_lifetime(copy self)
		get { storage.extracting(20...) }
	}
	@inline(always)
	package var isFragmentingPayload: Bool { moreFragments || fragmentOffset != 0 }

	/// The declared payload length, without checking that those bytes exist.
	@inline(always)
	package func payloadLength() throws(IPv4HeaderError) -> Int {
		let total = Int(totalLength)
		guard total >= headerLength else {
			throw .totalLengthTooSmall(required: headerLength, actual: total)
		}
		return total - headerLength
	}
}
