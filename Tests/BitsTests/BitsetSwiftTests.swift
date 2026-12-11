// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bitset/src/{lib,rank}.rs.
// Property tests use the deterministic fixture corpus.

import Compatibility
import Testing

@testable import Bits

@Suite("Bits::Bitset")
struct BitsetSwiftTests {
	@Test("word_boundaries_and_mutation")
	func wordBoundariesAndMutation() {
		#expect(MemoryLayout<Bitset256>.size == 32)
		#expect(Bitset256.bitCount == 256)
		var bits = Bitset256.full
		for i in 0..<256 {
			#expect(bits.test(i))
			bits.clear(i)
			#expect(!bits.test(i))
			#expect(bits.countOnes == 255 - i)
		}
		#expect(bits.isEmpty)
		bits.invert()
		#expect(bits == .full)
		#expect(~bits == .empty)
		let lhs = Bitset256.bitset([0, 63, 64, 127, 128, 191, 192, 255])
		let rhs = Bitset256.bitset([0, 64, 128, 192])
		bits = lhs
		bits &= rhs
		#expect(bits == rhs)
		bits |= lhs
		#expect(bits == lhs)
		bits <<= UInt8(1)
		#expect(bits.indices() == [1, 64, 65, 128, 129, 192, 193])
		bits >>= Int16(64)
		#expect(bits.indices() == [0, 1, 64, 65, 128, 129])
		#expect(Bitset256.empty.intersectionTop(lhs) == nil)
		#expect(!Bitset256.empty.intersects(lhs))
		#expect(lhs.unboundedShiftLeft(.max).isEmpty)
		#expect(lhs.unboundedShiftRight(.max).isEmpty)
	}

	@Test("generic_sizes_and_resize")
	func genericSizesAndResize() {
		let words: InlineArray<5, UInt64> = [1, 2, 4, 8, 16]
		let bits = Bitset<5>(words: words)
		#expect(bits.firstSet == 0)
		#expect(bits.lastSet == 260)
		#expect(bits.nextSet(196) == 260)
		let short = bits.resized(to: Bitset<2>.self, fillingWith: false)
		#expect(short.words[0] == 1)
		#expect(short.words[1] == 2)
		#expect(short == bits.resized(to: Bitset<2>.self, fillingWith: true))
		#expect(bits.resized(to: Bitset<5>.self, fillingWith: false) == bits)
		#expect(bits.resized(to: Bitset<0>.self, fillingWith: false).isEmpty)
		#expect(Bitset<0>.empty.countOnes == 0)
		#expect(Bitset<0>.empty.firstSet == nil)
		#expect(Bitset<0>.empty.intersectionTop(.empty) == nil)
		let empty = Bitset<0>.empty
		let emptyView = empty.bits()
		var emptyIterator = emptyView.makeBorrowingIterator()
		while emptyIterator.next() != nil { Issue.record("zero-word bitset must yield no indices") }
		#expect(Bitset<1>(words: [1]) < Bitset<1>(words: [2]))
		#expect(Bitset<2>(words: [0, .max]) < Bitset<2>(words: [1, 0]))
		#expect(Set([short, short]).count == 1)
		// Preserve v0.6.1 behavior outside the documented range until upstream fixes it.
		#expect(Bitset256(bitsUpTo: 319) == .full)
		#expect(Bitset256.full.rank(256) == 256)
	}

	@Test("rank_matches_indices")
	func rankMatchesIndices() {
		for input in BitsetCases.vectors {
			let bits = Bitset256.bitset(input)
			var expected = 0
			for i in 0..<256 {
				if input.contains(i) { expected += 1 }
				#expect(bits.rank(i) == expected)
				#expect(bits.rank256(i) == expected)
			}
		}
	}

	@Test("borrowed_iterator")
	func borrowedIterator() {
		let bits = Bitset256.bitset([0, 63, 64, 127, 128, 191, 192, 255])
		let view = bits.bits()
		var iterator = view.makeBorrowingIterator()
		#expect(iterator.nextSpan(maxCount: 0).isEmpty == true)
		#expect(iterator.skip(by: 3) == 3)
		#expect(iterator.nextSpan(maxCount: 1)[0] == 127)
		#expect(iterator.skip(by: 20) == 4)
		#expect(iterator.nextSpan().isEmpty == true)
		#expect(iterator.nextSpan().isEmpty == true)
		let after = bits.bits(after: 63)
		var result: [Int] = []
		var afterIterator = after.makeBorrowingIterator()
		while let bit = afterIterator.next() { result.append(bit) }
		#expect(result == [64, 127, 128, 191, 192, 255])
	}

	@Test("concrete_operators_match_generic")
	func concreteOperatorsMatchGeneric() {
		// The symbolic word count selects the generic overloads in this helper.
		func generic<let count: Int>(
			_ lhs: Bitset<count>,
			_ rhs: Bitset<count>
		) -> (
			Bitset<count>, Bitset<count>, Bitset<count>
		) {
			(lhs | rhs, lhs & rhs, ~lhs)
		}

		for (left, right) in zip(BitsetCases.vectors, BitsetCases.vectors.reversed()) {
			let lhs = Bitset256.bitset(left)
			let rhs = Bitset256.bitset(right)
			let (union, intersection, complement) = generic(lhs, rhs)
			#expect(lhs | rhs == union)
			#expect(lhs & rhs == intersection)
			#expect(~lhs == complement)
		}
		// Other sizes keep their existing generic behavior.
		let one = generic(Bitset<1>(words: [0x55]), Bitset<1>(words: [0xAA]))
		#expect(one.0.words[0] == 0xFF)
		#expect(one.1.words[0] == 0)
		#expect(one.2.words[0] == ~UInt64(0x55))
		let empty = generic(Bitset<0>.empty, Bitset<0>.empty)
		#expect(empty.0.isEmpty && empty.1.isEmpty && empty.2.isEmpty)
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("invalid_operations_trap", .disabled("Exit tests are unavailable on this platform"))
		func invalidOperationsTrap() {}
	#else
		@Test("invalid_operations_trap")
		func invalidOperationsTrap() async {
			await #expect(processExitsWith: .failure) { _ = Bitset256.empty << -1 }
			await #expect(processExitsWith: .failure) { _ = Bitset256.empty >> -1 }
			await #expect(processExitsWith: .failure) { _ = Bitset256.empty.test(256) }
			await #expect(processExitsWith: .failure) { _ = Bitset256.empty.test(-1) }
			await #expect(processExitsWith: .failure) { _ = Bitset256.empty.nextSet(256) }
			await #expect(processExitsWith: .failure) {
				_ = Bitset<1>.empty.resized(to: Bitset<2>.self, fillingWith: true)
			}
		}
	#endif
}
