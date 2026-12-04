// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("TCP packet construction boundaries")
struct TCPSegmentEncodingTests {
	@Test("Oversized configured MTUs retain the existing narrowed IP length", arguments: [false, true])
	func oversized(_ ipv6: Bool) {
		let local = ipv6 ? TCPEndpoint(address: .v6(.init(repeating: 1)), port: 80) : tcpLocal
		let remote = ipv6 ? TCPEndpoint(address: .v6(.init(repeating: 2)), port: 49500) : tcpRemote
		var segment = TCPSegment(source: local, destination: remote)
		segment.acknowledgment = 123
		let payload = [UInt8](repeating: 42, count: 65535)
		let packet = segment.encode(payload.span)
		let ipLength = ipv6 ? 40 : 20
		let count = packet.count
		#expect(count == ipLength + 20 + payload.count)
		let bytes = packet.bytes
		let offset = ipv6 ? 4 : 2
		let length = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
		#expect(length == UInt16(truncatingIfNeeded: 20 + payload.count + (ipv6 ? 0 : ipLength)))
		if !ipv6 {
			var sum = Sum16BitWords()
			sum.add(bytes.extracting(..<ipLength))
			#expect(sum.onesComplement == 0)
		}
		let ip = StackIPHeader(source: local.address, destination: remote.address, protocolNumber: 6)
		#expect(ip.transportChecksum(bytes.extracting(ipLength...), protocolNumber: 6) == 0)
		for index in (ipLength + 20)..<bytes.count { #expect(bytes[index] == 42) }
	}
}
