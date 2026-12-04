// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import BART
/// Eighteen wire bytes: an IPv6 address (IPv4 mapped when needed) and a big-endian port.
/// Interface scope is local socket metadata and is never written to the wire.
/// Decoding a wire endpoint always starts with scope zero.
@usableFromInline
package struct Endpoint: Sendable, Hashable, Comparable {
	package static let byteCount = 18
	package let addressV6: InlineArray<16, UInt8>
	package let port: UInt16
	package let scopeID: UInt32

	@usableFromInline
	package init(
		address: IPAddress,
		port: UInt16,
		scopeID: UInt32 = 0
	) {
		precondition(!address.isIPv4 || scopeID == 0)
		switch address {
		case .v4(let bytes):
			// IPv4-mapped IPv6 (::ffff:a.b.c.d): ten zero bytes, then 0xffff.
			addressV6 = InlineArray { i in i < 10 ? 0 : i < 12 ? 255 : bytes[i - 12] }
		case .v6(let bytes): addressV6 = bytes
		}
		self.port = port
		self.scopeID = scopeID
	}

	/// `fe80::/10`. Go never pings link-local CallMeMaybe candidates: they are
	/// meaningless without the sender's interface scope.
	package var isIPv6LinkLocal: Bool {
		addressV6[0] == 0xfe && addressV6[1] & 0xc0 == 0x80
	}

	package init(_ bytes: Span<UInt8>) throws(WireError) {
		guard bytes.count == Self.byteCount else { throw .invalidEndpointLength }
		self.init(validated: bytes)
	}

	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == Self.byteCount)
		addressV6 = bytes.bytes.load(fromByteOffset: 0, as: InlineArray<16, UInt8>.self)
		scopeID = 0
		port = bytes.bytes.load(fromByteOffset: 16, as: UInt16.self).bigEndian
	}

	package var address: IPAddress {
		for i in 0..<10 where addressV6[i] != 0 { return .v6(addressV6) }
		guard addressV6[10] == 255, addressV6[11] == 255 else { return .v6(addressV6) }
		return .v4(InlineArray { addressV6[12 + $0] })
	}

	package func write(to output: inout OutputSpan<UInt8>) throws(WireError) {
		try output.requireCapacity(Self.byteCount)
		append(to: &output)
	}

	func append(to output: inout OutputSpan<UInt8>) {
		output.appendBytes(addressV6.span)
		output.append(UInt8(port >> 8))
		output.append(UInt8(truncatingIfNeeded: port))
	}

	@usableFromInline
	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		guard lhs.port == rhs.port, lhs.scopeID == rhs.scopeID else { return false }
		for i in 0..<16 where lhs.addressV6[i] != rhs.addressV6[i] { return false }
		return true
	}

	@usableFromInline
	package func hash(into hasher: inout Hasher) {
		#if APPLE_26_SUBSTITUTES
			let byteSpan = addressV6.span
			for index in byteSpan.indices {
				let byte = byteSpan[index]
				hasher.combine(byte)
			}
		#else
			for byte in addressV6 { hasher.combine(byte) }
		#endif
		hasher.combine(port)
		hasher.combine(scopeID)
	}

	@usableFromInline
	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		let left = lhs.address
		let right = rhs.address
		if left.isIPv4 != right.isIPv4 { return left.isIPv4 }
		for i in 0..<left.byteCount where left[i] != right[i] { return left[i] < right[i] }
		if lhs.port != rhs.port { return lhs.port < rhs.port }
		return lhs.scopeID < rhs.scopeID
	}
}
