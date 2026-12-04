// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A nonzero byte encoding an octet prefix of length 0...7. Bit zero is
/// unused in prefix bitmaps; full /8 octets index the separate child bitmap.
@usableFromInline
package struct BaseIndex: Sendable, Hashable, Comparable {
	@usableFromInline
	package let rawValue: UInt8

	/// Like Rust's `new`: invalid programmer input traps.
	@usableFromInline
	package init(_ value: UInt8) {
		precondition(value != 0, "BaseIndex must be nonzero")
		rawValue = value
	}

	/// Like Rust's `try_new`, for values that have not already been validated.
	package init?(rawValue: UInt8) {
		guard rawValue != 0 else { return nil }
		self.rawValue = rawValue
	}

	@usableFromInline
	package init(
		octet: UInt8,
		prefixLength: UInt8
	) {
		precondition(prefixLength <= 7, "BaseIndex prefix length must be between 0 and 7")
		// Heap index: 1 << length selects the level, the octet's top `length` bits the node.
		self.init((octet >> (8 - prefixLength)) + (1 << prefixLength))
	}

	@usableFromInline
	package init(prefix7 octet: UInt8) {
		self.init(0x80 + (octet >> 1))
	}

	package var bitWidth: UInt8 { UInt8(8 - rawValue.leadingZeroBitCount) }

	package var prefix: (octet: UInt8, length: UInt8) {
		let length = bitWidth - 1
		let shift = 8 - length
		return ((rawValue & (UInt8.max >> shift)) << shift, length)
	}

	package func prefixBits(depth: Int) -> UInt8 {
		precondition(depth >= 0)
		// Preserve Rust's byte conversion after computing the stride's base bits.
		return UInt8(truncatingIfNeeded: depth * 8) + (bitWidth - 1)
	}

	package var range: ClosedRange<UInt8> {
		let (octet, length) = prefix
		return octet...(octet | ~BaseIndex.netMask(length))
	}

	package var parent: Self? { rawValue == 1 ? nil : Self(rawValue / 2) }

	package var children: (lower: Self, upper: Self)? {
		guard rawValue < 128 else { return nil }
		return (Self(rawValue * 2), Self(rawValue * 2 + 1))
	}

	/// Prefix order is address first, then length; numeric index order is
	/// length first. Keep these two orderings distinct, as in the reference.
	package func precedesInPrefixOrder(_ other: Self) -> Bool {
		let a = prefix
		let b = other.prefix
		return a.octet == b.octet ? a.length < b.length : a.octet < b.octet
	}

	@usableFromInline
	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.rawValue < rhs.rawValue
	}
}

extension BaseIndex: CustomStringConvertible, CustomDebugStringConvertible {
	@usableFromInline
	package var description: String { String(rawValue) }
	package var prefixDescription: String { "\(prefix.octet)/\(prefix.length)" }
	@usableFromInline
	package var debugDescription: String { "BaseIndex(\(rawValue) => \(prefixDescription))" }
}

extension BaseIndex {
	/// An octet mask whose `bits` most significant bits are set.
	package static func netMask(_ bits: UInt8) -> UInt8 {
		precondition(bits <= 8)
		return UInt8.max << (8 - bits)
	}
}
