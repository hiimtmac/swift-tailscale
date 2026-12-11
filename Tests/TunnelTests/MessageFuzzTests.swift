// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import WireFuzzSupport

@Suite("WireGuard deterministic fuzz replay")
struct MessageFuzzTests {
	@Test("Arbitrary bytes, forced message types, truncations, and alignments")
	func replay() {
		var seed: UInt64 = 0x6283_1234_8765_abcd
		for index in 0..<1024 {
			let length = index % 193
			var bytes = [UInt8]()
			for _ in 0..<length {
				seed = seed &* 6_364_136_223_846_793_005 &+ 1
				bytes.append(UInt8(truncatingIfNeeded: seed >> 32))
			}
			if !bytes.isEmpty, index % 2 == 0 { bytes[0] = UInt8(index % 4 + 1) }
			ParserFuzz.exercise(bytes.span)
		}
		for (type, size) in [(UInt8(1), 148), (2, 92), (3, 64), (4, 1500)] {
			let bytes = messageBytes(type: type, count: size)
			for offset in 0..<8 {
				let padded = Array(repeating: UInt8(0), count: offset) + bytes
				ParserFuzz.exercise(padded.span)
			}
		}
	}
}
