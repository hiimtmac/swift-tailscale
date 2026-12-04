// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import WireFuzzSupport

@Suite("Checked integer deterministic parser replay")
struct JSONIntegerFuzzTests {
	@Test("All widths see limits, truncation, delimiters and malformed UTF-8")
	func boundaryInputs() {
		for text in [
			"0", "-0", "127", "128", "255", "256", "-129", "9223372036854775807",
			"9223372036854775808", "18446744073709551615", "18446744073709551616",
			"170141183460469231731687303715884105728", "340282366920938463463374607431768211456",
			"[128,0]", "[18446744073709551616,null]", "1e100000", "1.0", "01", "-01",
			#"{"value":9223372036854775808}"#, #"{"a":1,x":2}"#,
		] {
			let bytes = Array(text.utf8)
			for end in 0...bytes.count {
				ParserFuzz.checkedJSONIntegers(bytes.span.extracting(..<end))
			}
		}
		for byte in UInt8.min...UInt8.max {
			let input: InlineArray<3, UInt8> = [49, byte, 93]
			ParserFuzz.checkedJSONIntegers(input.span)
		}
	}
}
