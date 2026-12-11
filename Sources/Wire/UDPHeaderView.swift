// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A read-only borrow of a UDP header, excluding any payload.
///
/// Construction requires eight bytes. It does not validate the declared UDP
/// length, checksum, or presence of a payload; those are packet-level checks.
@usableFromInline package struct UDPHeaderView: ~Escapable {
	@usableFromInline let storage: Span<UInt8>

	@_lifetime(copy bytes)
	@inlinable
	package init(_ bytes: Span<UInt8>) throws(UDPHeaderError) {
		guard bytes.count >= 8 else {
			throw .truncated(required: 8, actual: bytes.count)
		}
		storage = bytes.extracting(..<8)
		sourcePort = bytes.bytes.load(fromByteOffset: 0, as: UInt16.self).bigEndian
		destinationPort = bytes.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian
		length = bytes.bytes.load(fromByteOffset: 4, as: UInt16.self).bigEndian
		checksum = bytes.bytes.load(fromByteOffset: 6, as: UInt16.self).bigEndian
	}

	package var bytes: Span<UInt8> {
		@_lifetime(copy self)
		get { storage }
	}
	@inlinable
	package var headerLength: Int { storage.count }
	@usableFromInline package let sourcePort: UInt16
	@usableFromInline package let destinationPort: UInt16
	/// The wire length claim, including the header, without interpretation.
	@usableFromInline package let length: UInt16
	@usableFromInline package let checksum: UInt16
}
