// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Additional coverage for the ts_hexdump port.

import Compatibility
import Testing

@testable import Bits

@Suite("Hexdump Swift behavior")
struct HexdumpSwiftTests {
	@Test("all byte encodings", arguments: UInt8.min...UInt8.max)
	func byteEncodings(byte: UInt8) {
		let expectedASCII = byte > 0x20 && byte < 0x7F ? byte : 0x2E
		#expect(HexdumpLine.asciiByte(for: byte) == expectedASCII)
		for letterCase in [HexCase.lower, .upper] {
			let digits = letterCase.bytes(for: byte)
			let text = String(decoding: [digits[0], digits[1]], as: UTF8.self)
			let expected = String(byte, radix: 16, uppercase: letterCase == .upper)
			#expect(text == (byte < 16 ? "0" : "") + expected)
		}
	}

	@Test("Rust line fixtures", arguments: hexdumpCases)
	func referenceLines(fixture: HexdumpCase) {
		let bytes = (0..<fixture.byteCount).map(UInt8.init)
		let view = bytes.span
		for letterCase in [HexCase.lower, .upper] {
			let expected = letterCase == .lower ? fixture.lower : fixture.upper
			#expect(view.hexdumpString(letterCase) == expected)
			var iterator = view.hexdump(letterCase)
			var lines: [HexdumpLine] = []
			while let line = iterator.next() { lines.append(line) }
			#expect(lines.count == (fixture.byteCount + 15) / 16)
			// Lines own their output and remain valid after the iterator advances.
			#expect(lines.map(\.text).joined() == expected)
			for (index, line) in lines.enumerated() {
				let byteCount = min(16, fixture.byteCount - index * 16)
				#expect(line.bytes.count == 53 + byteCount)
				#expect(line.bytes[line.bytes.count - 1] == 0x0A)
			}
			let exhausted = iterator.next()
			let stillExhausted = iterator.next()
			#expect(exhausted == nil)
			#expect(stillExhausted == nil)
		}
	}

	@Test("lazy sequence input")
	func lazyInput() {
		let source = [UInt8(0), 0xAB, 0, 0xCD, 0xEF].lazy.filter { $0 != 0 }
		var iterator = HexIter(BorrowingIteratorAdapter(iterator: source.makeIterator()), case: .lower)
		var text = ""
		while let pair = iterator.next() {
			text.unicodeScalars.append(Unicode.Scalar(pair[0]))
			text.unicodeScalars.append(Unicode.Scalar(pair[1]))
		}
		#expect(text == "abcdef")
		var dump = HexdumpIter(BorrowingIteratorAdapter(iterator: source.makeIterator()), case: .upper)
		let line = dump.next()
		#expect(line?.text == "AB CD EF                                            ...\n")
	}

	@Test("dump exhaustion is permanent; hex forwards source exhaustion")
	func resumingSource() {
		let source = ResumingBytes()
		var hex = HexIter(BorrowingIteratorAdapter(iterator: source.makeIterator()), case: .lower)
		let first = hex.next()
		#expect(first?[0] == 0x61)
		let gap = hex.next()
		#expect(gap == nil)
		let resumed = hex.next()
		#expect(resumed?[0] == 0x63)

		var dump = HexdumpIter(BorrowingIteratorAdapter(iterator: source.makeIterator()), case: .upper)
		let line = dump.next()
		#expect(line?.text == "AB                                                  .\n")
		let end = dump.next()
		let stillEnd = dump.next()
		#expect(end == nil)
		#expect(stillEnd == nil)
	}

	@Test("hex writer propagates first error", arguments: 0...6)
	func writerFailure(after limit: Int) {
		let bytes: InlineArray<3, UInt8> = [0xAB, 0xCD, 0xEF]
		var output = ""
		var failed = false
		do {
			try bytes.span.writeHex(case: .lower) { (byte: UInt8) throws(WriteFailure) in
				if output.utf8.count == limit { throw .stopped }
				output.unicodeScalars.append(Unicode.Scalar(byte))
			}
		} catch {
			#expect(error == .stopped)
			failed = true
		}
		#expect(failed == (limit < 6))
		#expect(output == String("abcdef".prefix(limit)))
	}

	@Test("empty hex input never invokes writer")
	func emptyWriter() {
		let bytes: [UInt8] = []
		var calls = 0
		bytes.span.writeHex(case: .upper) { _ in calls += 1 }
		#expect(calls == 0)
		let view = bytes.span
		var iterator = view.hex(.lower)
		let end = iterator.next()
		#expect(end == nil)
	}
}

private enum WriteFailure: Error {
	case stopped
}

// Rust's HexIter does not fuse its source, whereas HexdumpIter does. An iterator
// that resumes after nil makes this otherwise invisible distinction testable.
private struct ResumingBytes: Sequence, IteratorProtocol {
	private var index = 0

	mutating func next() -> UInt8? {
		defer { index += 1 }
		switch index {
		case 0: return 0xAB
		case 2: return 0xCD
		default: return nil
		}
	}
}
