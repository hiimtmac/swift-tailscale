// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go tailscale.com v1.90.0, wgengine/magicsock/magicsock_test.go Test_packetLooksLike.
// The random STUN transaction is fixed to zero; all packet shapes/expectations are preserved.
import Dataplane
import Testing

private struct GoIdentificationCase: Sendable {
	let name: String
	let bytes: [UInt8]
	let type: PacketIdent.PacketType
	let encapsulated: Bool
}

@Suite("Go v1.90.0 magicsock")
struct GoPacketIdentTests {
	@Test("Test_packetLooksLike")
	func identify() {
		for test in GoPacketIdentTests.goIdentificationCases() {
			let result = PacketIdent.identify(test.bytes.span)
			// Unknown and plausible WireGuard share the validating tunnel owner.
			let owner: PacketIdent.PacketType = result.type == .unknown ? .wireguard : result.type
			#expect(owner == test.type, "\(test.name)")
			#expect((result.geneve != nil) == test.encapsulated, "\(test.name)")
		}
	}
}

extension GoPacketIdentTests {
	fileprivate static func goIdentificationCases() -> [GoIdentificationCase] {
		var key = [UInt8](repeating: 0, count: 32)
		key[1] = 1
		key[30] = 30
		key[31] = 31
		let disco: [UInt8] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + key
		let geneve: [UInt8] = [0, 0x80, 0x7a, 0x11, 0, 0, 1, 0]
		let encapsulated = geneve + disco
		// Binding success with XOR-MAPPED-ADDRESS 127.0.0.1:1 (RFC 5389).
		let stun: [UInt8] =
			[1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42]
			+ [UInt8](repeating: 0, count: 12) + [0, 0x20, 0, 8, 0, 1, 0x21, 0x13, 0x5e, 0x12, 0xa4, 0x43]
		var result = [
			GoIdentificationCase(
				name: "STUN binding success response",
				bytes: stun,
				type: .stunBinding,
				encapsulated: false
			),
			GoIdentificationCase(name: "naked disco", bytes: disco, type: .disco, encapsulated: false),
			GoIdentificationCase(
				name: "geneve encap disco",
				bytes: encapsulated,
				type: .disco,
				encapsulated: true
			),
			GoIdentificationCase(
				name: "geneve encap too short disco",
				bytes: Array(encapsulated.dropLast(32)),
				type: .wireguard,
				encapsulated: false
			),
		]
		for (offset, value, name): (Int, UInt8, String) in [
			(0, 0x40, "version"), (1, 0xbf, "reserved bits"), (7, 0xff, "vni lsb"),
		] {
			var bytes = encapsulated
			bytes[offset] = value
			result.append(
				GoIdentificationCase(
					name: "geneve encap disco nonzero geneve " + name,
					bytes: bytes,
					type: .wireguard,
					encapsulated: false
				)
			)
		}
		for (index, name) in ["Initiation", "Response", "Cookie Reply", "Transport"].enumerated() {
			var bytes = [UInt8](repeating: 0, count: encapsulated.count)
			bytes[0] = UInt8(index + 1)
			if index == 0 {
				result.append(
					GoIdentificationCase(
						name: "geneve encap wireguard",
						bytes: [0, 0x80, 0x7a, 0x12, 0, 0, 1, 0] + bytes,
						type: .wireguard,
						encapsulated: true
					)
				)
			}
			result.append(
				GoIdentificationCase(
					name: "naked WireGuard " + name + " type",
					bytes: bytes,
					type: .wireguard,
					encapsulated: false
				)
			)
		}
		return result
	}
}
