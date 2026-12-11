// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
import Testing
import Tunnel

@Suite("Public packet snapshot ownership")
struct NodePacketBytesTests {
	@Test("Copies only visible bytes and survives source reuse", arguments: [0, 1, 7, 8, 9, 31, 32, 33, 1500, 65_536])
	func snapshot(length: Int) {
		let payload = (0..<(length + 8)).map { UInt8(truncatingIfNeeded: $0) }
		var packet = Packet(payload.span)
		packet.removeFirst(8)
		let snapshot = Array(copying: packet.bytes)
		#expect(snapshot == Array(payload.dropFirst(8)))
		packet.resize(to: 0)
		packet.resize(to: length)
		#expect(Array(copying: packet.bytes) == [UInt8](repeating: 0, count: length))
		#expect(snapshot == Array(payload.dropFirst(8)))
	}
}
