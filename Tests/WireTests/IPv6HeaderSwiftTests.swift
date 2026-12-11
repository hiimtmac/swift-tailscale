// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("IPv6 Swift safety and boundary behavior")
struct IPv6HeaderSwiftTests {
	@Test("Every first byte and short length preserve error precedence")
	func firstByteAndLength() throws {
		for first in 0...255 {
			var bytes = InlineArray<42, UInt8>(repeating: 0xff)
			bytes[0] = UInt8(first)
			for count in 0...42 {
				let input = bytes.span.extracting(..<count)
				if count < 40 {
					expectIPv6Error(input, .truncated(required: 40, actual: count))
				} else if first >> 4 != 6 {
					expectIPv6Error(input, .unexpectedVersion(UInt8(first >> 4)))
				} else {
					let view = try IPv6HeaderView(input)
					let identical = view.bytes.isIdentical(to: input.extracting(..<40))
					#expect(identical)
					#expect(view.headerLength == 40)
				}
			}
		}
	}

	@Test("Packed traffic class and flow label bits stay independent, including unaligned loads")
	func packedFields() throws {
		for trafficClass in 0...255 {
			for labelHigh in 0...15 {
				var bytes = InlineArray<42, UInt8>(repeating: 0xff)
				bytes[1] = 0x60 | UInt8(trafficClass >> 4)
				bytes[2] = UInt8(truncatingIfNeeded: trafficClass << 4) | UInt8(labelHigh)
				bytes[3] = UInt8(trafficClass)
				bytes[4] = UInt8(255 - trafficClass)
				let view = try IPv6HeaderView(bytes.span.extracting(1..<41))
				#expect(view.trafficClass == UInt8(trafficClass))
				#expect(view.dscp == UInt8(trafficClass >> 2))
				#expect(view.ecn == UInt8(trafficClass & 3))
				let expected = UInt32(labelHigh << 16 | trafficClass << 8 | (255 - trafficClass))
				#expect(view.flowLabel == expected)
				#expect(view.payloadLength == 65_535)
			}
		}
	}

	@Test("Header-only acceptance: length claims, hop zero, unknown protocols and extension headers")
	func headerOnly() throws {
		// Hop-by-hop, routing, fragment, ESP, AH, no-next-header, destination options,
		// and an unknown value are all just next-header numbers at this layer.
		for next: UInt8 in [0, 43, 44, 50, 51, 59, 60, 255] {
			for length: UInt16 in [0, 1, 65_535] {
				var bytes = InlineArray<48, UInt8>(repeating: 0)
				bytes[0] = 0x60
				bytes[4] = UInt8(length >> 8)
				bytes[5] = UInt8(truncatingIfNeeded: length)
				bytes[6] = next
				let view = try IPv6HeaderView(bytes.span)
				#expect(view.payloadLength == length)
				#expect(view.nextHeader == next)
				#expect(view.hopLimit == 0)
				#expect(view.bytes.count == 40)
			}
		}
	}

	@Test("Owned addresses survive packet storage and preserve all octets")
	func ownedAddress() throws {
		func address() throws(IPv6HeaderError) -> InlineArray<16, UInt8> {
			var bytes = InlineArray<40, UInt8> { UInt8($0) }
			bytes[0] = 0x60
			return try IPv6HeaderView(bytes.span).source
		}

		let source = try address()
		for i in 0..<16 { #expect(source[i] == UInt8(i + 8)) }
	}
}
