// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bitset/src/{lib,rank}.rs.
// Property tests use the deterministic fixture corpus.

import Testing

@testable import Bits

extension Bitset256 {
	static func bitset(_ bits: [Int]) -> Bitset256 {
		Bitset256(bits: bits.span)
	}

	func indices() -> [Int] {
		var result: [Int] = []
		let view = self.bits()
		var iterator = view.makeBorrowingIterator()
		while let bit = iterator.next() { result.append(bit) }
		return result
	}
}
