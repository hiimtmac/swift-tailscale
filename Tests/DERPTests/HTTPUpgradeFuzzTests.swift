// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import WireFuzzSupport

@Suite("DERP HTTP upgrade deterministic fuzz replay")
struct HTTPUpgradeFuzzTests {
	@Test("Random input, HTTP mutations and every truncation close without stranded promises")
	func replay() {
		let response = Array(HTTPUpgradeTests.response.utf8)
		for cut in 0...response.count { ParserFuzz.derpHTTP(response.span.extracting(..<cut)) }
		var state: UInt32 = 0x1234_5678
		for sample in 0..<1024 {
			var bytes = sample % 2 == 0 ? response : [UInt8](repeating: 0, count: sample % 257)
			for index in bytes.indices {
				state ^= state << 13
				state ^= state >> 17
				state ^= state << 5
				if sample % 2 != 0 || Int(state) % 16 == 0 {
					bytes[index] = UInt8(truncatingIfNeeded: state)
				}
			}
			ParserFuzz.derpHTTP(bytes.span)
		}
	}
}
