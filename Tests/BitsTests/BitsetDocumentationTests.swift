// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bitset/src/{lib,rank}.rs.
// Property tests use the deterministic fixture corpus.

import Testing

@testable import Bits

@Suite("ts_bitset (doctests)")
struct BitsetDocumentationTests {
	@Test("Bitset::bits")
	func bitsDocExample() {
		#expect(Bitset256.bitset([1]).indices() == [1])
	}

	@Test("traits::BitsetStatic::bits")
	func staticBitsDocExample() {
		#expect(Bitset256.bitset([1]).indices() == [1])
	}

	@Test("rank::Bitset::rank")
	func rankDocExample() {
		let bits = Bitset256.bitset([3, 5, 120])
		#expect(bits.rank(5) == 2)
		#expect(bits.rank(119) == 2)
		#expect(bits.rank(120) == 3)
	}

	@Test("rank::Bitset256::rank256")
	func rank256DocExample() {
		let bits = Bitset256.bitset([3, 5, 120])
		#expect(bits.rank256(5) == 2)
		#expect(bits.rank256(119) == 2)
		#expect(bits.rank256(120) == 3)
	}
}
