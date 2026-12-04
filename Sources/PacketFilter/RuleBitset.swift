// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BitCollections

/// Keep the first word inline; Collections owns storage/algebra for higher rule IDs.
/// High members keep their original indices, so no conversion is needed at the boundary.
/// The scalar word keeps its operations visible within the filter module.
struct RuleBitset: ~Copyable, Sendable {
	private var low: UInt64 = 0
	private var high = BitSet()

	var firstSet: Int? { low == 0 ? high.first : low.trailingZeroBitCount }
	var lastSet: Int? { high.last ?? (low == 0 ? nil : 63 - low.leadingZeroBitCount) }
	var isEmpty: Bool { low == 0 && high.isEmpty }
	var countOnes: Int { low.nonzeroBitCount + high.count }

	func test(_ bit: Int) -> Bool {
		precondition(bit >= 0)
		return bit < 64 ? low & (UInt64(1) << bit) != 0 : high.contains(bit)
	}

	mutating func set(_ bit: Int) {
		precondition(bit >= 0)
		if bit < 64 { low |= UInt64(1) << bit } else { high.insert(bit) }
	}

	mutating func clear(_ bit: Int) {
		precondition(bit >= 0)
		if bit < 64 { low &= ~(UInt64(1) << bit) } else { high.remove(bit) }
	}

	mutating func clearAll() {
		low = 0
		// The BitSet overload retains capacity in Collections 1.7.3; an empty Range discards it.
		if !high.isEmpty { high.formIntersection(BitSet()) }
	}

	mutating func zeroFrom(_ bit: Int) {
		precondition(bit >= 0)
		if bit < 64 { low &= (UInt64(1) << bit) - 1 }
		if bit <= 64 {
			if !high.isEmpty { high.formIntersection(BitSet()) }
		} else {
			high.formIntersection(0..<bit)
		}
	}

	mutating func formUnion(_ other: borrowing Self) {
		low |= other.low
		if !other.high.isEmpty { high.formUnion(other.high) }
	}

	mutating func formIntersection(_ other: borrowing Self) {
		low &= other.low
		if !high.isEmpty { high.formIntersection(other.high) }
	}

	/// Owned iteration copies one inline word and shares the high CoW buffer.
	func bits() -> RuleSetBits {
		RuleSetBits(low: low, high: high)
	}
}
