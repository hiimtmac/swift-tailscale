// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Dataplane
import Testing
import struct Tunnel.Packet

@Suite("Pinned Rust routing destination vectors")
struct RouterReferenceTests {
	@Test("PacketMut::get_dst_addr matches at version and truncation boundaries")
	func destinations() throws {
		var count = 0
		for line in RouterDestinationFixtures.text.split(separator: "\n") {
			let fields = line.split(separator: " ")
			let first = try #require(UInt8(fields[0]))
			let length = try #require(Int(fields[1]))
			var bytes = (0..<length).map { UInt8(truncatingIfNeeded: $0 * 37) }
			if length > 0 { bytes[0] = first }
			let actual = Packet.destination(bytes.span)
			if fields[2] == "-" {
				#expect(actual == nil)
			} else {
				let actual = try #require(actual)
				var hex = ""
				for i in 0..<actual.byteCount {
					if actual[i] < 16 { hex += "0" }
					hex += String(actual[i], radix: 16)
				}
				#expect(hex == fields[2])
			}
			count += 1
		}
		#expect(count == 2304)
	}
}
