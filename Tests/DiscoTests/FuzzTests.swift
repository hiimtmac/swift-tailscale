// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import WireFuzzSupport

@Suite("Disco deterministic fuzz replay")
struct DiscoFuzzTests {
	@Test("authenticated vectors, truncations and tag mutations")
	func cryptoReplay() {
		for line in discoCryptoVectors.split(separator: "\n") {
			let fields = line.split(separator: "|")
			let packet = cryptoHex(fields[3])
			ParserFuzz.disco(packet.span)
			for length in [0, 6, 38, 62, 77, 78, packet.count - 1] {
				ParserFuzz.disco(packet.span.extracting(..<min(length, packet.count)))
			}
			var tampered = packet
			tampered[62] ^= 1
			ParserFuzz.disco(tampered.span)
		}
	}

	@Test("Pinned cases, wrapper lengths, bit flips, eight alignments and random bodies")
	func replay() {
		for line in discoReferenceCases.split(separator: "\n") {
			let bytes = discoHexBytes(line.split(separator: "|", omittingEmptySubsequences: false)[0])
			ParserFuzz.disco(bytes.span)
		}
		var state: UInt64 = 0x8d73_a51b_37c9_102f
		for iteration in 0..<4096 {
			let count = iteration % 257
			var bytes = [UInt8]()
			for _ in 0..<count {
				state = state &* 6_364_136_223_846_793_005 &+ 1
				bytes.append(UInt8(truncatingIfNeeded: state >> 32))
			}
			if bytes.count >= 2 {
				bytes[0] = UInt8(iteration % 3 + 1)
				bytes[1] = iteration % 4 == 0 ? 1 : 0
			}
			for offset in 0...min(7, bytes.count) { ParserFuzz.disco(bytes.span.extracting(offset...)) }
			if bytes.count >= 6 {
				bytes.replaceSubrange(0..<6, with: [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac])
				ParserFuzz.disco(bytes.span)
				bytes[iteration % 6] ^= 1
				ParserFuzz.disco(bytes.span)
			}
		}
		let maximum = [UInt8]([3, 0]) + [UInt8](repeating: 255, count: 18 * 3640)
		ParserFuzz.disco(maximum.span)
	}
}
