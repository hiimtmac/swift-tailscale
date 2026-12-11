// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Source: tailscale-rs v0.6.1, ts_bitset/src/lib.rs and
// ts_bitset/proptest-regressions/lib.txt.

// Reproducible bitvec()/nonempty_bitvec() equivalents: sorted, unique u8
// indices, empty/full sets, every singleton, and 256 generated sets.
// Includes the saved upstream shift regression: bits = [108], shift = 256.
enum BitsetCases {
	static let vectors: [[Int]] = {
		var result = [[], Array(0..<256), [108], [0, 63, 64, 127, 128, 191, 192, 255]]
		result += (0..<256).map { [$0] }
		var state: UInt64 = 0x9912_4200_36CB_6660
		for count in 0..<256 {
			var bits = Set<Int>()
			for _ in 0..<count {
				state = state &* 6_364_136_223_846_793_005 &+ 1
				bits.insert(Int(state >> 56))
			}
			result.append(bits.sorted())
		}
		return result
	}()

	static let nonemptyVectors = vectors.filter { !$0.isEmpty }
}
