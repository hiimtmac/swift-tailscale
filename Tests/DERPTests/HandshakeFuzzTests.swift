// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Testing
import WireFuzzSupport

@Suite("DERP handshake deterministic fuzz replay")
struct HandshakeFuzzTests {
	@Test("authenticated corpus, mutations and arbitrary JSON/envelopes")
	func replay() {
		for row in handshakeVectors {
			var input = row.serverGreeting()
			input.writeBytes(row.serverInfoFrame().readableBytesSpan)
			ParserFuzz.derpHandshake(input.readableBytesUInt8Span)
			ParserFuzz.derpHandshake(row.message.span)
			for index in 0..<input.readableBytes {
				var changed = input
				changed.setInteger(UInt8(0xff), at: index)
				ParserFuzz.derpHandshake(changed.readableBytesUInt8Span)
			}
		}
		var random: UInt32 = 0x7265_6376
		for length in 0..<512 {
			var bytes = [UInt8](repeating: 0, count: length)
			for index in bytes.indices {
				random ^= random << 13
				random ^= random >> 17
				random ^= random << 5
				bytes[index] = UInt8(truncatingIfNeeded: random)
			}
			ParserFuzz.derpHandshake(bytes.span)
		}
	}
}
