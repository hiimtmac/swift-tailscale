// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Bits

private let lpmTable = InlineArray<256, Bitset256> { index in
	var entry = Bitset256.empty
	var ancestor = index
	// Heap order: each index's parent is index / 2.
	while ancestor > 0 {
		entry.set(ancestor)
		ancestor >>= 1
	}
	return entry
}

let lpmLookupTableBytes = MemoryLayout.size(ofValue: lpmTable)

extension BaseIndex {
	/// The index itself and all its ancestors. Intersect with a node's occupied
	/// prefixes; the highest remaining index is its longest matching prefix.
	/// The returned 32-byte inline value owns its bits and does not allocate.
	@usableFromInline
	package var matchingPrefixes: Bitset256 {
		lpmTable[Int(rawValue)]
	}
}
