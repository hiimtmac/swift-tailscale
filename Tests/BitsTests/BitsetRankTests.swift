// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bitset/src/{lib,rank}.rs.
// Property tests use the deterministic fixture corpus.

import Testing

@testable import Bits

@Suite("ts_bitset::rank::test")
struct BitsetRankTests {
	@Test("rank_lut")
	func rankMasks() {
		for i in 0..<256 {
			#expect(Bitset256.buildRankMask(i) == Bitset256.bitset(Array(0...i)))
		}
	}

	@Test("rank")
	func rank() {
		let bits = Bitset256.bitset([0, 3, 5, 7, 11, 62, 63, 64, 70, 150, 255])
		for (index, count) in [
			(0, 1), (1, 1), (2, 1), (3, 2), (4, 2), (62, 6),
			(63, 7), (64, 8), (150, 10), (254, 10), (255, 11),
		] {
			#expect(bits.rank(index) == count)
			#expect(bits.rank256(index) == count)
		}
	}
}
