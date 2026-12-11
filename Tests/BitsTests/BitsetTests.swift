// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bitset/src/{lib,rank}.rs.
// Property tests use the deterministic fixture corpus.

import Testing

@testable import Bits

@Suite("ts_bitset::test")
struct BitsetTests {
	@Test("is_empty")
	func isEmpty() {
		let bits = Bitset256.empty
		#expect(bits.isEmpty)
		#expect(bits.countOnes == 0)
		let words = bits.words
		for index in words.indices {
			let word = words[index]
			#expect(word == 0)
		}
	}

	@Test("first_last_set")
	func firstLastSet() {
		#expect(Bitset256.empty.firstSet == nil)
		#expect(Bitset256.bitset([0]).firstSet == 0)
		#expect(Bitset256.empty.lastSet == nil)
		#expect(Bitset256.bitset([0]).lastSet == 0)
	}

	@Test("debug_impl")
	func debugImplementation() {
		let zeroWord = "00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000"
		#expect(
			Bitset256.empty.debugDescription
				== "Bitset<4>([0] \(zeroWord) [64] \(zeroWord) [128] \(zeroWord) [192] \(zeroWord))"
		)
		#expect(
			Bitset256.bitset([0, 8, 64, 63]).debugDescription
				== "Bitset<4>([0] 10000000 10000000 00000000 00000000 00000000 00000000 00000000 00000001 [64] 10000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 [128] \(zeroWord) [192] \(zeroWord))"
		)
	}

	@Test("bits_after")
	func bitsAfter() {
		let bits = Bitset256.bitset([1, 2, 3])
		#expect(bits.indices().count == 3)
		for i in 0..<256 {
			var result: [Int] = []
			let view = bits.bits(after: UInt8(i))
			var bitIterator = view.makeBorrowingIterator()
			while let bit = bitIterator.next() { result.append(bit) }
			#expect(result == [1, 2, 3].filter { $0 > i })
		}
	}

	@Test("with_bits_upto")
	func withBitsUpTo() {
		for end in [0, 1, 63, 64, 256] {
			let bits = Bitset256(bitsUpTo: end)
			#expect(bits.countOnes == end)
			#expect(bits.indices() == Array(0..<end))
		}
		let bits = Bitset256(bitsUpTo: 64)
		#expect(bits.words[0] == UInt64.max)
		for i in 1..<4 { #expect(bits.words[i] == 0) }
		#expect(Bitset<1>(bitsUpTo: 0).isEmpty)
		#expect(Bitset<1>(bitsUpTo: 1).test(0))
		#expect(!Bitset<1>(bitsUpTo: 1).test(1))
		#expect(Bitset<1>(bitsUpTo: 63).countOnes == 63)
		#expect(Bitset<1>(bitsUpTo: 64).countOnes == 64)
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("with_bits_upto_overflow", .disabled("Exit tests are unavailable on this platform"))
		func withBitsUpToOverflow() {}
	#else
		@Test("with_bits_upto_overflow")
		func withBitsUpToOverflow() async {
			await #expect(processExitsWith: .failure) { _ = Bitset256(bitsUpTo: 321) }
		}
	#endif

	@Test("shl")
	func shiftLeft() {
		for i in 0..<256 {
			let bits = Bitset256.bitset([i])
			#expect(bits << 0 == bits)
			for shift in 1..<(256 - i) {
				let shifted = bits << shift
				#expect(shifted.countOnes == bits.countOnes)
				#expect(shifted.firstSet == i + shift)
			}
			#expect(bits.unboundedShiftLeft(UInt32(256 - i)) == .empty)
		}
	}

	@Test("shr")
	func shiftRight() {
		for i in 0..<256 {
			let bits = Bitset256.bitset([255 - i])
			#expect(bits >> 0 == bits)
			for shift in 1..<(256 - i) {
				let shifted = bits >> shift
				#expect(shifted.countOnes == bits.countOnes)
				#expect(shifted.firstSet == 255 - i - shift)
			}
			#expect(bits.unboundedShiftRight(UInt32(256 - i)) == .empty)
		}
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("shl_overflow", .disabled("Exit tests are unavailable on this platform"))
		func shiftLeftOverflow() {}
	#else
		@Test("shl_overflow")
		func shiftLeftOverflow() async {
			await #expect(processExitsWith: .failure) { _ = Bitset256.bitset([0]) << 256 }
		}
	#endif

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("shr_overflow", .disabled("Exit tests are unavailable on this platform"))
		func shiftRightOverflow() {}
	#else
		@Test("shr_overflow")
		func shiftRightOverflow() async {
			await #expect(processExitsWith: .failure) { _ = Bitset256.bitset([0]) >> 256 }
		}
	#endif

	@Test("is_empty_size_exhaustive")
	func isEmptySizeExhaustive() {
		for input in BitsetCases.vectors {
			let bits = Bitset256.bitset(input)
			#expect(bits.countOnes == input.count)
			#expect(bits.isEmpty == input.isEmpty)
		}
	}

	@Test("set", arguments: 0..<256)
	func setBit(i: Int) {
		var bits = Bitset256.empty
		bits.set(i)
		#expect(bits.countOnes == 1)
		#expect(!bits.isEmpty)
		#expect(bits == Bitset256.bitset([i]))
	}

	@Test("first_last_set_multi")
	func firstLastSetMulti() {
		for input in BitsetCases.nonemptyVectors {
			let bits = Bitset256.bitset(input)
			#expect(!bits.isEmpty)
			#expect(bits.countOnes == input.count)
			#expect(bits.firstSet == input.first)
			#expect(bits.lastSet == input.last)
		}
	}

	@Test("bits")
	func bitsIteration() {
		for input in BitsetCases.vectors {
			let bits = Bitset256.bitset(input)
			#expect(bits.countOnes == input.count)
			#expect(bits.indices() == input)
		}
	}

	@Test("next_set_empty", arguments: 0..<256)
	func nextSetEmpty(i: Int) {
		#expect(Bitset256.empty.nextSet(i) == nil)
	}

	@Test("next_set_single", arguments: 0..<256)
	func nextSetSingle(i: Int) {
		let bits = Bitset256.bitset([i])
		for j in 0...i { #expect(bits.nextSet(j) == i) }
		for j in (i + 1)..<256 { #expect(bits.nextSet(j) == nil) }
	}

	@Test("next_set_multi")
	func nextSetMulti() {
		for input in BitsetCases.nonemptyVectors {
			let bits = Bitset256.bitset(input)
			for i in 0..<256 { #expect(bits.nextSet(i) == input.first { $0 >= i }) }
		}
	}

	@Test("union")
	func union() {
		for (input, other) in zip(BitsetCases.vectors, BitsetCases.vectors.reversed()) {
			let bits = Bitset256.bitset(input) | Bitset256.bitset(other)
			#expect(bits.indices() == Set(input + other).sorted())
		}
	}

	@Test("intersection")
	func intersection() {
		for (input, other) in zip(BitsetCases.vectors, BitsetCases.vectors.reversed()) {
			let lhs = Bitset256.bitset(input)
			let rhs = Bitset256.bitset(other)
			let expected = Set(input).intersection(other).sorted()
			#expect(lhs.intersects(rhs) == !expected.isEmpty)
			#expect((lhs & rhs).indices() == expected)
		}
	}

	@Test("intersection_top", arguments: 0..<256)
	func intersectionTop(i: Int) {
		var bits = Bitset256(words: [0x0123_4567_89AB_CDEF, .max, 0xAAAA_AAAA_AAAA_AAAA, .max])
		var other = Bitset256(words: [.max, 0xFEDC_BA98_7654_3210, .max, 0x5555_5555_5555_5555])
		for j in i..<256 {
			bits.clear(j)
			other.clear(j)
		}
		bits.set(i)
		other.set(i)
		#expect(bits.intersectionTop(other) == i)
	}

	@Test("shifts")
	func shifts() {
		for input in BitsetCases.nonemptyVectors {
			let bits = Bitset256.bitset(input)
			for amount: UInt32 in 0..<257 {
				let left = bits.unboundedShiftLeft(amount)
				#expect(left.countOnes <= bits.countOnes)
				let backRight = left.unboundedShiftRight(amount)
				#expect(backRight.countOnes == left.countOnes)
				#expect(bits | backRight == bits)
				let right = bits.unboundedShiftRight(amount)
				#expect(right.countOnes <= bits.countOnes)
				let backLeft = right.unboundedShiftLeft(amount)
				#expect(backLeft.countOnes == right.countOnes)
				#expect(bits | backLeft == bits)
			}
		}
	}
}
