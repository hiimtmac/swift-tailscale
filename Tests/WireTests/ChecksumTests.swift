// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Test inputs: etherparse 0.19.0 checksum.rs and net/ipv4_header.rs.

import Testing

@testable import Wire

@Suite("etherparse::checksum::sum16_bit_words_tests")
struct Sum16BitWordsTests {
	@Test("new") func new() {
		#expect(Sum16BitWords().onesComplement == 0xffff)
	}

	@Test("default") func defaultValue() {
		#expect(Sum16BitWords().onesComplement == 0xffff)
	}

	@Test("add_slice") func slice() {
		check([0x12, 0x34], 0xedcb)
	}

	@Test("add_2bytes") func two() {
		check([0xf0, 0x0f], 0x0ff0)
	}

	@Test("add_4bytes") func four() {
		check([0x12, 0x34, 0x56, 0x78], 0x9753)
	}

	@Test("add_8bytes") func eight() {
		check([0x12, 0x34, 0x56, 0x78, 0x23, 0x22, 0x34, 0x11], 0x4020)
	}

	@Test("add_16bytes") func sixteen() {
		let bytes: [UInt8] = [
			0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43,
			0x21,
		]
		check(bytes, checksumOracle(bytes))
	}

	@Test("ones_complement") func complement() {
		check([0xf0, 0x0f], 0x0ff0)
	}

	@Test("to_ones_complement_with_no_zero") func nonzero() {
		var sum = Sum16BitWords()
		let bytes: [UInt8] = [0xff, 0xff]
		sum.add(bytes.span)
		#expect(sum.onesComplement == 0)
		#expect(sum.onesComplementWithNoZero == 0xffff)
		var ordinary = Sum16BitWords()
		ordinary.addWord(0xf00f)
		#expect(ordinary.onesComplementWithNoZero == 0x0ff0)
	}

	@Test("clone_eq") func copy() {
		var sum = Sum16BitWords()
		sum.addWord(0x1234)
		var copy = sum
		copy.addWord(1)
		#expect(sum.onesComplement == 0xedcb)
		#expect(copy.onesComplement == 0xedca)
	}

	private func check(
		_ bytes: [UInt8],
		_ expected: UInt16
	) {
		var sum = Sum16BitWords()
		sum.add(bytes.span)
		#expect(sum.onesComplement == expected)
	}
}

@Suite("etherparse::checksum::u64_16bit_word::tests")
struct ChecksumWordTests {
	@Test("add_8bytes_test") func eight() {
		var sum = Sum16BitWords()
		sum.addWord(.max)
		sum.addWord(.max)
		#expect(sum.sum == .max)
		var ordinary = Sum16BitWords()
		ordinary.addWord(0x1234_5678_1234_5678)
		ordinary.addWord(0x2345_6789_1122_3344)
		#expect(ordinary.sum == 0x3579_be01_2356_89bc)
	}

	@Test("add_4bytes_test") func four() {
		carry(0xffff_ffff)
	}

	@Test("add_2bytes_test") func two() {
		carry(0xffff)
	}

	private func carry(_ word: UInt64) {
		var sum = Sum16BitWords()
		sum.addWord(.max)
		sum.addWord(word)
		#expect(sum.sum == word)
	}

	@Test("add_slice_test") func slice() {
		let base: [UInt8] = [
			0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
			0x10,
		]
		for count in 0...16 {
			var sum = Sum16BitWords()
			sum.addWord(1)
			sum.add(base.span.extracting(..<count))
			#expect(sum.onesComplement == checksumOracle([0, 1] + base.prefix(count)))
		}
		let carries: [UInt8] = [
			0xf1, 0x11, 0x10, 0xf0, 0xf2, 0x12, 0x11, 0xf1, 0xf3, 0x13, 0x12, 0xf2, 0xf4, 0x14, 0x13,
			0xf3,
		]
		var sum = Sum16BitWords()
		sum.addWord(1)
		sum.add(carries.span)
		#expect(sum.onesComplement == checksumOracle([0, 1] + carries))
	}

	@Test("ones_complement_test") func fold() {
		let inputs: [UInt64] = [
			0, 0xffff, 0x1234, 0x2456_1345_2345_1234, 0x1234_f234_1456_f123, 0x02f6_e312_7fd7_9a20,
		]
		for word in inputs {
			var sum = Sum16BitWords()
			sum.addWord(word)
			let bytes = (0..<8).map { UInt8(truncatingIfNeeded: word >> ((7 - $0) * 8)) }
			#expect(sum.onesComplement == checksumOracle(bytes))
		}
	}

	@Test("ones_complement_with_no_zero_test") func noZero() {
		for word: UInt64 in [0, 0xffff, 0x1234, 0x2456_1345_2345_1234, 0x1234_f234_1456_f123] {
			var sum = Sum16BitWords()
			sum.addWord(word)
			#expect(
				sum.onesComplementWithNoZero == (sum.onesComplement == 0 ? 0xffff : sum.onesComplement)
			)
		}
	}

	@Test("u32_u16_comparison") func oracleComparison() {
		// Independent 16-bit network-order oracle replaces Rust's duplicate 32-bit backend.
		for count in 0..<4095 {
			let bytes = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 31 + count * 17) }
			var sum = Sum16BitWords()
			sum.add(bytes.span)
			#expect(sum.onesComplement == checksumOracle(bytes))
		}
	}
}

@Suite("etherparse::net::ipv4_header::test")
struct IPv4ChecksumTests {
	@Test("calc_header_checksum") func checksum() throws {
		for (flags, options, expected): (UInt8, [UInt8], UInt16) in [
			(0x40, [], 0xd582), (0x20, [], 0xf582), (0x40, [1, 2, 3, 4, 5, 6, 7, 8], 0xc36e),
		] {
			var bytes: [UInt8] =
				[
					0x45 + UInt8(options.count / 4), 0, 0, 60, 0, 0, flags, 0, 4, 17, 0xab, 0xcd, 192, 168, 1,
					1, 212, 10, 11, 123,
				] + options
			#expect(try IPv4HeaderView(bytes.span).calculateChecksum() == expected)
			bytes[10] = UInt8(expected >> 8)
			bytes[11] = UInt8(truncatingIfNeeded: expected)
			#expect(try IPv4HeaderView(bytes.span).isChecksumValid)
			bytes[8] ^= 1
			#expect(try !IPv4HeaderView(bytes.span).isChecksumValid)
		}
	}
}

// Intentionally simple independent oracle: add individual 16-bit network words,
// folding after every pair. It cannot share the production wide-load/carry bug.
func checksumOracle(_ bytes: [UInt8]) -> UInt16 {
	var sum: UInt32 = 0
	for i in stride(from: 0, to: bytes.count, by: 2) {
		sum += UInt32(bytes[i]) << 8
		if i + 1 < bytes.count { sum += UInt32(bytes[i + 1]) }
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ~UInt16((sum & 0xffff) + (sum >> 16))
}

func checksumHex(_ hex: Substring) -> [UInt8] {
	let chars = Array(hex.utf8)
	return stride(from: 0, to: chars.count, by: 2).map {
		UInt8(String(decoding: chars[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
	}
}

func checksumDecimal(_ text: Substring) -> [UInt8] {
	text.split(separator: ",").map { UInt8($0)! }
}
