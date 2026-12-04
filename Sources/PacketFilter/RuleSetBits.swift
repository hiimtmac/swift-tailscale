// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BitCollections

struct RuleSetBits: Sequence {
	let low: UInt64
	let high: BitSet

	struct Iterator: IteratorProtocol {
		var low: UInt64
		var high: BitSet.Iterator

		mutating func next() -> Int? {
			if low == 0 { return high.next() }
			let bit = low.trailingZeroBitCount
			low &= low - 1
			return bit
		}
	}

	func makeIterator() -> Iterator {
		Iterator(low: low, high: high.makeIterator())
	}
}
