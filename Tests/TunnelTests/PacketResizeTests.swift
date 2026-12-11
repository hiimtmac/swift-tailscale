// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel

@Suite("Tunnel owned packet resizing")
struct PacketResizeTests {
	@Test("Growth allocates sufficient framing room; shrinking cannot reveal old bytes")
	func resize() {
		let original: InlineArray<5, UInt8> = [1, 2, 3, 4, 5]
		var packet = Packet(original.span)
		packet.resize(to: 32)
		do {
			let bytes = packet.bytes
			#expect(bytes.count == 32)
			for index in bytes.indices { #expect(bytes[index] == (index < 5 ? original[index] : 0)) }
		}
		packet.resize(to: 2)
		packet.resize(to: 5)
		do {
			let bytes = packet.bytes
			#expect(bytes[0] == 1)
			#expect(bytes[1] == 2)
			#expect(bytes[2] == 0)
			#expect(bytes[4] == 0)
		}
		packet.removeFirst(2)
		packet.resize(to: 257)
		do {
			let bytes = packet.bytes
			#expect(bytes.count == 257)
			for index in bytes.indices { #expect(bytes[index] == 0) }
		}
	}
}
