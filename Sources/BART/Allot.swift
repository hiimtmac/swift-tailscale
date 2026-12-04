// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Bits

private struct AllotEntry: Sendable {
	var prefixes: Bitset256 = .empty
	var fringe: Bitset256 = .empty
}

private let allotTable = InlineArray<256, AllotEntry> { index in
	var entry = AllotEntry()
	guard index > 0 else { return entry }
	// A binary tree level's descendants are contiguous. Expanding these ranges
	// avoids Rust's 512-element traversal queue while generating identical bits.
	var lower = index
	var upper = index + 1
	while lower < 256 {
		for bit in lower..<upper { entry.prefixes.set(bit) }
		lower *= 2
		upper *= 2
	}
	for bit in (lower - 256)..<(upper - 256) { entry.fringe.set(bit) }
	return entry
}

let allotLookupTableBytes = MemoryLayout.size(ofValue: allotTable)

extension BaseIndex {
	/// Covered /0.../7 indices, INCLUDING the supplied index. This follows the
	/// Rust implementation and tests, despite its "strictly more-specific" comment.
	package var coveredPrefixes: Bitset256 {
		allotTable[Int(rawValue)].prefixes
	}

	/// Covered /8 octets, indexed by their full byte value, including octet zero.
	package var coveredFringe: Bitset256 {
		allotTable[Int(rawValue)].fringe
	}
}
