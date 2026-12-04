// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("Netstack hostile input replay")
struct HostilePacketTests {
	@Test("All saved ingress prefixes and deterministic byte mutations remain bounded")
	func replay() throws {
		var interface = StackInterface(configuration: .init())
		try interface.setAddresses([
			.v4([127, 0, 0, 1]), .v6([0xfd, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
		])
		_ = interface.openRaw(ipv4: true, protocolNumber: 99)
		_ = interface.openRaw(ipv4: false, protocolNumber: 44)
		var checked = 0
		for line in InterfacePackets.text.split(separator: "\n") {
			let fields = line.split(separator: "|", omittingEmptySubsequences: false)
			if fields[3].hasPrefix("tx") { continue }
			for packet in fields[4].split(separator: ",") {
				let digits = Array(packet.utf8)
				let original = stride(from: 0, to: digits.count, by: 2).map {
					UInt8(String(decoding: digits[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
				}
				for length in 0...original.count {
					let bytes = Array(original.prefix(length))
					check(interface.process(Packet(bytes.span), now: .seconds(checked)))
					checked += 1
				}
				for index in original.indices {
					var bytes = original
					bytes[index] ^= 255
					// Recompute an intact IPv4 header so payload/fragment mutations reach
					// the actual consumer instead of only exercising checksum rejection.
					if bytes.count >= 20, bytes[0] == 0x45 {
						bytes[10] = 0
						bytes[11] = 0
						var sum = Sum16BitWords()
						sum.add(bytes.span.extracting(..<20))
						bytes[10] = UInt8(sum.onesComplement >> 8)
						bytes[11] = UInt8(truncatingIfNeeded: sum.onesComplement)
					}
					check(interface.process(Packet(bytes.span), now: .seconds(checked)))
					checked += 1
				}
			}
		}
		#expect(checked > 2000)
	}

	private func check(_ packets: consuming UniqueArray<Packet>) {
		for i in 0..<packets.count { #expect(packets[i].count <= 1280) }
	}
}
