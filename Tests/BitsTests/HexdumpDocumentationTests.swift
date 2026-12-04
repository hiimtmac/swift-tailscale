// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_hexdump/src/{lib,iter}.rs doctests. At v0.7.1
// they live in crates/utils/ts_util/src/fmt/{hex,iter}.rs, the byte doctests as unit
// tests fmt::hex::test::{ascii_for_byte, hex_chars_for_byte}. Inputs are unchanged.
// Display names retain historical aliases and identify the current paths.

import Testing

@testable import Bits

@Suite("ts_hexdump (doctests)")
struct HexdumpDocumentationTests {
	@Test("get_ascii_char_for_byte (ts_util::fmt::hex::test::ascii_for_byte)")
	func asciiCharacters() {
		#expect(HexdumpLine.asciiByte(for: 0x00) == 0x2E)
		#expect(HexdumpLine.asciiByte(for: 0x20) == 0x2E)
		#expect(HexdumpLine.asciiByte(for: 0x21) == 0x21)
		#expect(HexdumpLine.asciiByte(for: 0x41) == 0x41)
		#expect(HexdumpLine.asciiByte(for: 0x7F) == 0x2E)
	}

	@Test("get_hex_chars_for_byte (ts_util::fmt::hex::test::hex_chars_for_byte)")
	func hexCharacters() {
		func text(
			_ byte: UInt8,
			_ letterCase: HexCase
		) -> String {
			let pair = letterCase.bytes(for: byte)
			return String(decoding: [pair[0], pair[1]], as: UTF8.self)
		}

		#expect(text(0x00, .upper) == "00")
		#expect(text(0x20, .upper) == "20")
		#expect(text(0x20, .lower) == "20")
		#expect(text(0x21, .upper) == "21")
		#expect(text(0x4C, .upper) == "4C")
		#expect(text(0x4C, .lower) == "4c")
		#expect(text(0x7F, .upper) == "7F")
	}

	@Test("AsHexExt::hex (ts_util::fmt::AsHexExt::hex)")
	func hexIterator() {
		let bytes = Array("Hello Tailscale!".utf8)

		func text(_ letterCase: HexCase) -> String {
			let view = bytes.span
			var iterator = view.hex(letterCase)
			var result = ""
			while let pair = iterator.next() {
				result.unicodeScalars.append(Unicode.Scalar(pair[0]))
				result.unicodeScalars.append(Unicode.Scalar(pair[1]))
			}
			return result
		}

		#expect(text(.lower) == "48656c6c6f205461696c7363616c6521")
		#expect(text(.upper) == "48656C6C6F205461696C7363616C6521")
	}

	@Test("AsHexExt::hexdump (ts_util::fmt::AsHexExt::hexdump)")
	func hexdumpIterator() {
		let bytes = Array("Hello Tailscale!".utf8)

		func text(_ letterCase: HexCase) -> String {
			let view = bytes.span
			var iterator = view.hexdump(letterCase)
			var result = ""
			while let line = iterator.next() { result += line.text }
			return result
		}

		#expect(
			text(.lower)
				== "48 65 6c 6c 6f 20 54 61   69 6c 73 63 61 6c 65 21   Hello.Tailscale!\n"
		)
		#expect(
			text(.upper)
				== "48 65 6C 6C 6F 20 54 61   69 6C 73 63 61 6C 65 21   Hello.Tailscale!\n"
		)
	}

	@Test("hex_fmt (ts_util::fmt::hex_fmt)")
	func hexWriter() {
		let bytes: InlineArray<3, UInt8> = [0xAB, 0xCD, 0xEF]
		var result = ""
		bytes.span.writeHex(case: .lower) { result.unicodeScalars.append(Unicode.Scalar($0)) }
		#expect(result == "abcdef")
	}

	@Test("iter::IterFmt (ts_util::fmt::IterFmt)")
	func iteratorFormatter() {
		let bytes: InlineArray<6, UInt8> = [0x1, 0x2, 0x3, 0x4, 0xA, 0xB]
		let formatter = IterFmt(bytes.span)
		let padded = formatter.string { byte in
			let digits = String(byte, radix: 16, uppercase: true)
			return String(repeating: "0", count: 2 - digits.count) + digits
		}
		#expect(padded == "010203040A0B")
		#expect(formatter.string { String($0, radix: 16) } == "1234ab")
	}
}
