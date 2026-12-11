// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Additional coverage for ts_hexdump::IterFmt.

import Testing

@testable import Bits

@Suite("IterFmt Swift behavior")
struct IterFmtTests {
	@Test("delimiter only between elements", arguments: 0...3)
	func delimiters(count: Int) {
		let values = Array(1...3).prefix(count)
		let formatter = IterFmt(values.span, delimiter: " → ")
		let expected = ["", "1", "1 → 2", "1 → 2 → 3"][count]
		#expect(formatter.string { String($0) } == expected)
		// Formatting again starts at the beginning, like Rust's cloned iterator.
		#expect(formatter.string { String($0) } == expected)
		#expect(IterFmt(values.span).string { String($0) } == ["", "1", "12", "123"][count])
	}

	@Test("presentation applies independently to each element")
	func elementFormatting() {
		let values: InlineArray<3, Int> = [1, 2, 10]
		let formatter = IterFmt(values.span, delimiter: ":")
		#expect(formatter.string { String($0, radix: 2) } == "1:10:1010")
		#expect(formatter.string { String($0, radix: 8) } == "1:2:12")
		#expect(formatter.string { "[\($0)]" } == "[1]:[2]:[10]")
		#expect(
			formatter.string { String(repeating: "0", count: 3 - String($0).count) + String($0) }
				== "001:002:010"
		)
	}

	@Test("borrow noncopyable elements")
	func noncopyableElements() {
		let values: InlineArray<2, Number> = [Number(value: 3), Number(value: 7)]
		let formatter = IterFmt(values.span, delimiter: ",")
		#expect(formatter.string { String($0.value) } == "3,7")
	}

	@Test("writer failure stops before formatting next element")
	func writerFailure() {
		let values = [1, 2, 3]
		let formatter = IterFmt(values.span, delimiter: ":")
		var output = ""
		var formatted: [Int] = []
		var failed = false
		do {
			try formatter.write(
				to: { (text: String) throws(FormatFailure) in
					if text == ":" { throw .stopped }
					output += text
				},
				format: { (value: Int) throws(FormatFailure) in
					formatted.append(value)
					return String(value)
				}
			)
		} catch {
			#expect(error == .stopped)
			failed = true
		}
		#expect(failed)
		#expect(output == "1")
		#expect(formatted == [1])
	}

	@Test("element error preserves already written delimiter")
	func elementFailure() {
		let values = [1, 2, 3]
		let formatter = IterFmt(values.span, delimiter: ":")
		var output = ""
		var failed = false
		do {
			try formatter.write(
				to: { (text: String) throws(FormatFailure) in output += text },
				format: { (value: Int) throws(FormatFailure) in
					if value == 2 { throw .stopped }
					return String(value)
				}
			)
		} catch {
			#expect(error == .stopped)
			failed = true
		}
		#expect(failed)
		#expect(output == "1:")
	}
}

private enum FormatFailure: Error {
	case stopped
}

private struct Number: ~Copyable {
	let value: Int
}
