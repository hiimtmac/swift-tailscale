// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Address bytes in network order. No parsing, allocation, or platform networking
/// dependency is needed by the routing tree.
@usableFromInline
package enum IPAddress: Sendable, Hashable {
	case v4(InlineArray<4, UInt8>)
	case v6(InlineArray<16, UInt8>)

	@inlinable
	package var isIPv4: Bool {
		switch self {
		case .v4: true
		case .v6: false
		}
	}

	@usableFromInline
	package var byteCount: Int { isIPv4 ? 4 : 16 }

	@usableFromInline
	package subscript(index: Int) -> UInt8 {
		switch self {
		case .v4(let bytes): bytes[index]
		case .v6(let bytes): bytes[index]
		}
	}

	/// The address bytes zero-padded to 16, the layout BART's path prefix helpers take.
	@inlinable
	var zeroPaddedBytes: InlineArray<16, UInt8> {
		InlineArray { $0 < byteCount ? self[$0] : 0 }
	}

	@usableFromInline
	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		switch (lhs, rhs) {
		case (.v4(let left), .v4(let right)):
			return left.span.bytes.load(fromByteOffset: 0, as: UInt32.self)
				== right.span.bytes.load(fromByteOffset: 0, as: UInt32.self)
		case (.v6(let left), .v6(let right)):
			return left.span.bytes.load(fromByteOffset: 0, as: UInt128.self)
				== right.span.bytes.load(fromByteOffset: 0, as: UInt128.self)
		default: return false
		}
	}

	@usableFromInline
	package func hash(into hasher: inout Hasher) {
		// Hash the address family as well as its bytes. Equality still resolves collisions.
		switch self {
		case .v4(let bytes):
			hasher.combine(UInt8(4))
			hasher.combine(bytes.span.bytes.load(fromByteOffset: 0, as: UInt32.self))
		case .v6(let bytes):
			hasher.combine(UInt8(6))
			hasher.combine(bytes.span.bytes.load(fromByteOffset: 0, as: UInt128.self))
		}
	}

	func masked(to length: UInt8) -> Self {
		func byte(_ i: Int) -> UInt8 {
			let bits = min(8, max(0, Int(length) - i * 8))
			return self[i] & BaseIndex.netMask(UInt8(bits))
		}

		switch self {
		case .v4: return .v4(InlineArray<4, UInt8> { byte($0) })
		case .v6: return .v6(InlineArray<16, UInt8> { byte($0) })
		}
	}
}
