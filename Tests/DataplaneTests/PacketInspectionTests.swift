// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_dataplane inbound etherparse::SlicedPacket policy, selected Rust b44db0da2dc2.
import PacketFilter
import Testing

@testable import Dataplane

@Suite("Dataplane IP inspection")
struct PacketInspectionTests {
	@Test("IP/UDP length validation, ports, fragments and padding", arguments: [false, true])
	func lengths(ipv6: Bool) {
		let original = udpPacket(ipv6: ipv6)
		#expect(PacketInspection.inspect(original.span)?.info.port == 80)
		var bytes = original + [0, 0, 0]
		#expect(PacketInspection.inspect(bytes.span)?.length == original.count)
		for length in 0..<original.count {
			#expect(PacketInspection.inspect(original.span.extracting(..<length)) == nil)
		}
		let udp = ipv6 ? 40 : 20
		bytes[udp + 5] = 7
		#expect(PacketInspection.inspect(bytes.span) == nil)
		bytes[udp + 5] = 0
		#expect(PacketInspection.inspect(bytes.span)?.info.port == 80)
		if !ipv6 {
			bytes[6] = 0x20
			bytes[udp + 5] = 1
			#expect(PacketInspection.inspect(bytes.span)?.info.port == 0)
		}
	}

	@Test("IPv6 extension chain resolves final protocol and rejects malformed order")
	func extensions() {
		var bytes = udpPacket(ipv6: true)
		bytes[5] += 16
		bytes[6] = 0
		bytes.insert(contentsOf: [60, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0], at: 40)
		#expect(PacketInspection.inspect(bytes.span)?.info.ipProto == .udp)
		#expect(PacketInspection.inspect(bytes.span)?.info.port == 80)
		bytes[40] = 0
		#expect(PacketInspection.inspect(bytes.span) == nil)
		bytes[40] = 60
		bytes[49] = 255
		#expect(PacketInspection.inspect(bytes.span) == nil)
	}

	@Test("RFC 8200 fragment bits, including the DP1 etherparse 0.19.0 mismatch")
	func fragmentBits() {
		var bytes = udpPacket(ipv6: true)
		bytes[5] += 8
		bytes[6] = 44
		bytes.insert(contentsOf: [17, 0, 0, 0, 0, 0, 0, 0], at: 40)
		for flags in UInt16.min...UInt16.max {
			bytes[42] = UInt8(flags >> 8)
			bytes[43] = UInt8(truncatingIfNeeded: flags)
			let fragmented = flags >> 3 != 0 || flags & 1 != 0
			#expect(PacketInspection.inspect(bytes.span)?.info.port == (fragmented ? 0 : 80))
		}
	}
}
