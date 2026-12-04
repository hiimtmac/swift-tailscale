// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_dataplane::packet_ident has no upstream tests. Go v1.90.0 magicsock is wire authority.
import Testing

@testable import Dataplane

@Suite("Dataplane packet classification")
struct PacketIdentTests {
	@Test("STUN signature is a dispatch hint, including malformed length claims")
	func stun() {
		var bytes = [UInt8](repeating: 0, count: 20)
		bytes[1] = 1
		bytes.replaceSubrange(4..<8, with: [0x21, 0x12, 0xa4, 0x42])
		bytes[2] = 0xff
		bytes[3] = 0xff
		#expect(PacketIdent.identify(bytes.span).type == .stunBinding)
		bytes[1] = 2
		#expect(PacketIdent.identify(bytes.span).type == .unknown)
		bytes[1] = 1
		bytes[0] = 0x40
		#expect(PacketIdent.identify(bytes.span).type == .unknown)
		bytes[0] = 0
		bytes.removeLast()
		#expect(PacketIdent.identify(bytes.span).type == .unknown)
	}

	@Test("Go Disco dispatch requires magic and sender key, not an authenticated box")
	func disco() {
		let bytes = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + [UInt8](repeating: 0, count: 56)
		for length in 0...bytes.count {
			#expect(
				PacketIdent.identify(bytes.span.extracting(..<length)).type
					== (length >= 38 ? .disco : .unknown)
			)
		}
	}

	@Test("WireGuard plausibility never authenticates a packet")
	func wireguard() {
		for first in UInt8.min...UInt8.max {
			var bytes = [UInt8](repeating: 0, count: 16)
			bytes[0] = first
			#expect(
				PacketIdent.identify(bytes.span).type == ((1...4).contains(first) ? .wireguard : .unknown)
			)
			bytes[1] = 1
			#expect(PacketIdent.identify(bytes.span).type == .unknown)
		}
	}

	@Test("Go Geneve dispatch preserves encapsulation metadata and fixed offset")
	func geneve() {
		let disco = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + [UInt8](repeating: 0, count: 32)
		var bytes: [UInt8] = [0, 0x80, 0x7a, 0x11, 1, 2, 3, 0] + disco
		let ident = PacketIdent.identify(bytes.span)
		#expect(ident.type == .disco && ident.payloadOffset == 8)
		#expect(ident.geneve?.control == true && ident.geneve?.virtualNetworkID == 0x010203)
		bytes[1] = 1
		#expect(PacketIdent.identify(bytes.span).type == .unknown)
		bytes[1] = 0
		bytes[3] = 0x12
		#expect(PacketIdent.identify(bytes.span).type == .wireguard)
		bytes[3] = 0x13
		#expect(PacketIdent.identify(bytes.span).type == .unknown)
	}

	@Test("Classification signatures tolerate unaligned spans and reject every damaged magic byte", arguments: 0..<8)
	func unalignedSignatures(offset: Int) {
		let cases: [(PacketIdent.PacketType, [UInt8], [Int])] = [
			(.wireguard, [4] + [UInt8](repeating: 0, count: 15), [0, 1, 2, 3]),
			(.stunBinding, [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42] + [UInt8](repeating: 0, count: 12), [4, 5, 6, 7]),
			(.disco, [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + [UInt8](repeating: 0, count: 32), [0, 1, 2, 3, 4, 5]),
		]
		for (type, packet, magic) in cases {
			let bytes = [UInt8](repeating: 0xff, count: offset) + packet
			#expect(PacketIdent.identify(bytes.span.extracting(offset...)).type == type)
			for count in 0..<packet.count {
				#expect(PacketIdent.identify(bytes.span.extracting(offset..<(offset + count))).type == .unknown)
			}
			for index in magic {
				var damaged = bytes
				damaged[offset + index] ^= 0x80
				#expect(PacketIdent.identify(damaged.span.extracting(offset...)).type == .unknown)
			}
		}
	}
}
