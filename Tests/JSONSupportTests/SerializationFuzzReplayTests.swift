// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import WireFuzzSupport

@Suite("swift-serialization deterministic parser replay")
struct JSONFuzzReplayTests {
	@Test("valid, truncated, escaped, numeric and invalid UTF-8 inputs")
	func boundaryInputs() {
		for text in [
			"{}", "[]", "null", "true", "1", "1.5", "1e20", "-1", "\"\\uD83D\\uDD11\"",
			"{\"nested\":[true,false,null,{},[]]}",
		] {
			let bytes = Array(text.utf8)
			for end in 0...bytes.count { ParserFuzz.json(bytes.span.extracting(..<end)) }
		}
		for first in UInt8.min...UInt8.max {
			let bytes: InlineArray<3, UInt8> = [0x22, first, 0x22]
			ParserFuzz.json(bytes.span)
		}
	}
}
