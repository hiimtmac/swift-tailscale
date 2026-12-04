// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Inputs from etherparse 0.19.0 checksum::u32_16bit_word::tests.
// Swift uses one 64-bit backend on all targets. These tests compare the folded
// checksum, not Rust's private 32-bit/native-endian accumulator representation.

import Testing

@testable import Wire

@Suite("etherparse::checksum::u32_16bit_word::tests")
struct Checksum32ReferenceTests {
	@Test("add_4bytes_test")
	func four() {
		check(start: 0, bytes: [0, 0, 0, 0], expectedSum: 0)
		check(start: .max, bytes: [0xff, 0xff, 0xff, 0xff], expectedSum: .max)
		check(start: 0x1234_5678, bytes: [0x23, 0x45, 0x67, 0x89], expectedSum: 0x3579_be01)
	}

	@Test("add_2bytes_test")
	func two() {
		check(start: 0, bytes: [0, 0], expectedSum: 0)
		check(start: .max, bytes: [0xff, 0xff], expectedSum: 0xffff)
		check(start: 0x1234_5678, bytes: [0x23, 0x45], expectedSum: 0x1234_79bd)
	}

	@Test("add_slice_test")
	func slice() {
		let bytes: [UInt8] = [
			0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
			0x10,
		]
		let carries: [UInt8] = [
			0xf1, 0x11, 0x10, 0xf0, 0xf2, 0x12, 0x11, 0xf1, 0xf3, 0x13, 0x12, 0xf2, 0xf4, 0x14, 0x13,
			0xf3,
		]
		for input in [bytes, carries] {
			for count in [0, 13, 14, 15, 16] {
				var sum = Sum16BitWords()
				sum.addWord(count == 0 ? 0x1234 : 1)
				sum.add(input.span.extracting(..<count))
				#expect(
					sum.onesComplement
						== checksumOracle((count == 0 ? [0x12, 0x34] : [0, 1]) + input.prefix(count))
				)
			}
		}
	}

	@Test("ones_complement_test")
	func fold() {
		for (word, expected): (UInt64, UInt16) in [
			(0, 0xffff), (0xffff, 0), (0x1234, 0xedcb),
			(0x2345_1234, 0xca86), (0x1456_f123, 0xfa85),
		] {
			var sum = Sum16BitWords()
			sum.addWord(word)
			#expect(sum.onesComplement == expected)
		}
	}

	@Test("ones_complement_with_no_zero_test")
	func noZero() {
		for (word, expected): (UInt64, UInt16) in [
			(0, 0xffff), (0xffff, 0xffff), (0x1234, 0xedcb),
			(0x2345_1234, 0xca86), (0x1456_f123, 0xfa85),
		] {
			var sum = Sum16BitWords()
			sum.addWord(word)
			#expect(sum.onesComplementWithNoZero == expected)
		}
	}

	private func check(
		start: UInt32,
		bytes: [UInt8],
		expectedSum: UInt32
	) {
		var sum = Sum16BitWords()
		sum.addWord(UInt64(start))
		sum.add(bytes.span)
		let expectedBytes = (0..<4).map { UInt8(truncatingIfNeeded: expectedSum >> ((3 - $0) * 8)) }
		#expect(sum.onesComplement == checksumOracle(expectedBytes))
	}
}
