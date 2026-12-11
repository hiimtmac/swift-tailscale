// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import WireFuzzSupport

@Suite("DERP framing deterministic fuzz replay")
struct CodecFuzzTests {
	@Test("Random lengths, types, partial bodies and concatenated frames")
	func replay() {
		var state: UInt32 = 0x1234_5678
		for sample in 0..<2048 {
			let length = sample % 257
			var bytes = [UInt8](repeating: 0, count: length)
			for i in bytes.indices {
				state ^= state << 13
				state ^= state >> 17
				state ^= state << 5
				bytes[i] = UInt8(truncatingIfNeeded: state)
			}
			if length >= 5, sample % 3 != 0 {
				let bodyLength = sample % 2 == 0 ? length - 5 : sample % length
				bytes[1] = 0
				bytes[2] = 0
				bytes[3] = UInt8(truncatingIfNeeded: bodyLength >> 8)
				bytes[4] = UInt8(truncatingIfNeeded: bodyLength)
			}
			ParserFuzz.derp(bytes.span)
		}
	}
}
