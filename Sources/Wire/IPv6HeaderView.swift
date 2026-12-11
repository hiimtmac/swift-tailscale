// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow of the fixed 40-byte IPv6 header.
///
/// Construction checks the version and available header bytes. It does not
/// follow extension headers or validate the declared payload's presence.
@usableFromInline package struct IPv6HeaderView: ~Escapable {
	@usableFromInline let storage: Span<UInt8>

	/// Retains only the base header. The view inherits the input's lifetime.
	@_lifetime(copy bytes)
	@inlinable
	package init(_ bytes: Span<UInt8>) throws(IPv6HeaderError) {
		guard bytes.count >= 40 else {
			throw .truncated(required: 40, actual: bytes.count)
		}
		let version = bytes[0] >> 4
		guard version == 6 else { throw .unexpectedVersion(version) }
		storage = bytes.extracting(..<40)
	}

	package var bytes: Span<UInt8> {
		@_lifetime(copy self)
		get { storage }
	}
	@inlinable
	package var version: UInt8 { storage[0] >> 4 }
	@inlinable
	package var headerLength: Int { 40 }
	@inlinable
	package var trafficClass: UInt8 { (storage[0] & 15) << 4 | storage[1] >> 4 }
	/// Differentiated Services Code Point: the six traffic-class bits.
	@inlinable
	package var dscp: UInt8 { trafficClass >> 2 }
	/// Explicit Congestion Notification: the two congestion-signalling bits.
	@inlinable
	package var ecn: UInt8 { trafficClass & 3 }
	/// The 20-bit flow identifier, without version or traffic-class bits.
	@inlinable
	package var flowLabel: UInt32 {
		storage.bytes.load(fromByteOffset: 0, as: UInt32.self).bigEndian & 0x000f_ffff
	}
	/// Declared bytes after the base header, including any extension headers.
	/// Zero is returned unchanged; jumbo-payload options are not interpreted.
	@inlinable
	package var payloadLength: UInt16 {
		storage.bytes.load(fromByteOffset: 4, as: UInt16.self).bigEndian
	}
	/// Identifies the next extension header or transport protocol, without traversal.
	@inlinable
	package var nextHeader: UInt8 { storage[6] }
	@inlinable
	package var hopLimit: UInt8 { storage[7] }
	// Owned inline addresses can outlive the packet, matching Rust's [u8; 16].
	// A checked raw load copies the fixed byte array without a temporary element loop.
	@inlinable
	package var source: InlineArray<16, UInt8> {
		storage.bytes.load(fromByteOffset: 8, as: InlineArray<16, UInt8>.self)
	}
	@inlinable
	package var destination: InlineArray<16, UInt8> {
		storage.bytes.load(fromByteOffset: 24, as: InlineArray<16, UInt8>.self)
	}
}
