// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go Tailcat e00cdde: tailcat_test.go (address tests) and wire_test.go.

import CBOR
import BART
import Keys
import Testing

@testable import Tailcat

private func keyBytes(_ entries: [Int: UInt8]) -> NodePublicKey {
	NodePublicKey(bytes: InlineArray { UInt8(entries[$0] ?? 0) })
}

/// CBOR for a map of text keys to byte strings, as Go's `cbor.Marshal(map[string][]byte)`.
private func address(_ entries: [(String, [UInt8])]) -> Address {
	var encoder = CBOREncoder()
	encoder.map(count: entries.count)
	for (key, value) in entries {
		encoder.text(key)
		encoder.bytes(value.span)
	}
	return Address(text: "tc" + Base64URL.encode(encoder.bytes))
}

@Suite("tailcat")
struct AddressTests {
	static let goldenKey = keyBytes([1: 1, 2: 2, 31: 31])

	@Test("TestAddr/just_key")
	func justKey() throws {
		let info = ConnectionInfo(serverPublicKey: Self.goldenKey)
		#expect(info.address.text == "tcoWFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHw")
		let back = try ConnectionInfo(parsing: info.address)
		#expect(back.serverPublicKey == Self.goldenKey)
		#expect(back.regions.isEmpty && back.regionID == 0)
	}

	@Test("TestAddr/region_id")
	func regionID() throws {
		let info = ConnectionInfo(serverPublicKey: Self.goldenKey, regionID: 10)
		#expect(info.address.text == "tcomFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH2FpCg")
		#expect(try ConnectionInfo(parsing: info.address).regionID == 10)
	}

	@Test("TestAddr/key_with_full_custom_region")
	func fullCustomRegion() throws {
		let info = ConnectionInfo(
			serverPublicKey: Self.goldenKey,
			regions: [
				RelayRegion(nodes: [
					RelayNode(name: "1a", hostName: "my-derp.custom.example", ipv4: "400.400.400.400"),
					RelayNode(name: "1b", hostName: "my-derp2.custom.example", ipv4: "400.400.400.400"),
				])
			]
		)
		let back = try ConnectionInfo(parsing: info.address)
		#expect(
			back.regions == [
				RelayRegion(
					regionID: 1,
					regionCode: "1",
					nodes: [
						RelayNode(
							name: "my-derp.custom.example",
							regionID: 1,
							hostName: "my-derp.custom.example",
							ipv4: "400.400.400.400"
						),
						RelayNode(
							name: "my-derp2.custom.example",
							regionID: 1,
							hostName: "my-derp2.custom.example",
							ipv4: "400.400.400.400"
						),
					]
				)
			]
		)
	}

	@Test("TestAddr/remove_implicit_fields_on_marshal")
	func removeImplicitFields() throws {
		let info = ConnectionInfo(
			serverPublicKey: Self.goldenKey,
			regions: [
				RelayRegion(
					regionID: 123,
					regionName: "Seattle",
					nodes: [
						RelayNode(name: "1a", regionID: 123, hostName: "tc1a.ipn.dev"),
						RelayNode(name: "1b", regionID: 123, hostName: "derp1b.tailscale.com"),
					]
				)
			]
		)
		let back = try ConnectionInfo(parsing: info.address)
		#expect(
			back.regions == [
				RelayRegion(
					regionID: 1,
					regionCode: "1",
					nodes: [
						RelayNode(name: "tc1a.ipn.dev", regionID: 1, hostName: "tc1a.ipn.dev"),
						RelayNode(name: "derp1b.tailscale.com", regionID: 1, hostName: "derp1b.tailscale.com"),
					]
				)
			]
		)
	}

	@Test("TestAddrSeparateDiscoKey")
	func separateDiscoKey() throws {
		let node = NodePrivateKey()
		let disco = node.tailcatDiscoKey().publicKey
		let info = ConnectionInfo(serverPublicKey: node.publicKey, serverDiscoPublicKey: disco, regionID: 10)
		let back = try ConnectionInfo(parsing: info.address)
		#expect(back.serverDiscoPublicKey == disco)
		#expect(back.serverDiscoPublicKey != DiscoPublicKey(bytes: back.serverPublicKey.copyBytes()))
		#expect(node.tailcatDiscoKey().publicKey == disco)
		// Treating the disco key visible on direct paths as the node key must
		// not reconstruct the address.
		let reconstructed = ConnectionInfo(serverPublicKey: NodePublicKey(bytes: disco.copyBytes()), regionID: 10)
		#expect(reconstructed.address != info.address)
	}

	@Test("TestAddrPresharedKey")
	func presharedKey() throws {
		let key = PresharedKey.random()
		#expect(!key.isZero)
		let node = NodePrivateKey()
		var info = ConnectionInfo(
			serverPublicKey: node.publicKey,
			serverDiscoPublicKey: node.tailcatDiscoKey().publicKey,
			presharedKey: key,
			regionID: 10
		)
		#expect(try ConnectionInfo(parsing: info.address).presharedKey == key)
		#expect(PresharedKey(text: key.text) == key)
		#expect(key.text.hasPrefix("psk:"))
		let withKey = info.address.text.count
		info.presharedKey = .zero
		#expect(info.address.text.count < withKey)
	}

	@Test("TestAddrHybrid (aaf4a7d)")
	func hybridAddress() throws {
		let node = NodePrivateKey()
		let classic = ConnectionInfo(
			serverPublicKey: node.publicKey,
			serverDiscoPublicKey: node.tailcatDiscoKey().publicKey,
			presharedKey: .random(),
			regionID: 10
		)
		var hybrid = classic
		hybrid.hybrid = true
		let parsed = try ConnectionInfo(parsing: hybrid.address)
		#expect(parsed.hybrid)
		#expect(parsed.presharedKey == classic.presharedKey.forHybrid)
		let parsedClassic = try ConnectionInfo(parsing: classic.address)
		#expect(!parsedClassic.hybrid)
		var noKey = hybrid
		noKey.presharedKey = .zero
		let parsedNoKey = try ConnectionInfo(parsing: noKey.address)
		#expect(parsedNoKey.hybrid && parsedNoKey.presharedKey.isZero)
		// The CBOR bool costs 2 bytes; the shorter key saves 16 (base64 rounds).
		#expect(hybrid.address.text.count <= classic.address.text.count - 18)
	}

	@Test("TestOldClientsRejectHybridAddr: the classic 32-byte key rule rejects a hybrid address's key")
	func oldClientsRejectHybrid() throws {
		var info = ConnectionInfo(serverPublicKey: NodePrivateKey().publicKey, presharedKey: .random(), regionID: 10)
		info.hybrid = true
		let bytes = Base64URL.decode(info.address.text.dropFirst(2).utf8)!
		let item = try CBORItem(decoding: bytes.span)
		// Earlier clients, Swift's included, decoded "q" as a 32-byte key.
		var presharedKey: CBORItem?
		try item.fields(ConnectionInfo.wireFields) { index, value throws(AddressError) in
			if index == 2 { presharedKey = value }
		}
		let field = try #require(presharedKey)
		#expect(throws: AddressError.invalidField) { try field.key() }
	}

	@Test(
		"TestParseAddrMalformedHybrid",
		arguments: [(true, 32), (false, 16), (true, 15), (true, 17)] as [(Bool, Int)]
	)
	func malformedHybrid(hybrid: Bool, length: Int) {
		let server = NodePrivateKey().publicKey.copyBytes()
		// Named arrays: a span of a temporary array argument crashes Swift 6.4.1's IRGen here.
		let serverBytes = (0..<32).map { server[$0] }
		let keyBytes = [UInt8](repeating: 0, count: length)
		var encoder = CBOREncoder()
		encoder.map(count: hybrid ? 3 : 2)
		encoder.text("p")
		encoder.bytes(serverBytes.span)
		if hybrid {
			encoder.text("y")
			encoder.boolean(true)
		}
		encoder.text("q")
		encoder.bytes(keyBytes.span)
		#expect(throws: AddressError.invalidPresharedKeyLength(length)) {
			try ConnectionInfo(parsing: Address(text: "tc" + Base64URL.encode(encoder.bytes)))
		}
	}

	@Test("ForHybrid keeps the first 128 bits and zeroes the rest")
	func forHybrid() {
		let key = PresharedKey(bytes: InlineArray { UInt8($0 + 1) })
		let hybrid = key.forHybrid
		let expected = PresharedKey(bytes: InlineArray { $0 < 16 ? UInt8($0 + 1) : 0 })
		#expect(hybrid == expected)
		#expect(hybrid.forHybrid == hybrid)
	}

	@Test("TestParseAddrMalformedPublicKey", arguments: [31, 33])
	func malformedPublicKey(length: Int) {
		#expect(throws: AddressError.invalidField) {
			try ConnectionInfo(parsing: address([("p", [UInt8](repeating: 0, count: length))]))
		}
	}

	@Test("TestParseAddrMalformedDiscoPublicKey", arguments: [31, 33])
	func malformedDiscoPublicKey(length: Int) {
		let server = NodePrivateKey().publicKey.copyBytes()
		#expect(throws: AddressError.invalidField) {
			try ConnectionInfo(
				parsing: address([("p", (0..<32).map { server[$0] }), ("k", [UInt8](repeating: 0, count: length))])
			)
		}
	}

	@Test("TestParseAddrMalformedPresharedKey", arguments: [31, 33])
	func malformedPresharedKey(length: Int) {
		let server = NodePrivateKey().publicKey.copyBytes()
		#expect(throws: AddressError.invalidPresharedKeyLength(length)) {
			try ConnectionInfo(
				parsing: address([("p", (0..<32).map { server[$0] }), ("q", [UInt8](repeating: 0, count: length))])
			)
		}
	}

	@Test("TestParseAddrNullInArrays")
	func nullInArrays() {
		var key = CBOREncoder()
		key.bytes(Self.goldenKey.bytes)
		// {"p": key, "r": [null]} and {"p": key, "r": [{"i": 1, "N": [null]}]}
		let nullRegion = [0xa2, 0x61, 0x70] + key.bytes + [0x61, 0x72, 0x81, 0xf6]
		let nullNode =
			[0xa2, 0x61, 0x70] + key.bytes + [0x61, 0x72, 0x81, 0xa2, 0x61, 0x69, 0x01, 0x61, 0x4e, 0x81, 0xf6]
		#expect(throws: AddressError.nullRegion) {
			try ConnectionInfo(parsing: Address(text: "tc" + Base64URL.encode(nullRegion)))
		}
		#expect(throws: AddressError.nullNode) {
			try ConnectionInfo(parsing: Address(text: "tc" + Base64URL.encode(nullNode)))
		}
	}

	@Test("TestClientRejectsLegacyAddr prerequisite: legacy addresses lack a disco key")
	func legacyAddressHasNoDiscoKey() throws {
		let legacy = ConnectionInfo(serverPublicKey: NodePrivateKey().publicKey, regionID: 10)
		let disco = try ConnectionInfo(parsing: legacy.address).serverDiscoPublicKey
		#expect(disco == DiscoPublicKey(bytes: .init(repeating: 0)))
	}

	@Test("Client.isValidAddress decodes as ParseAddr does, legacy addresses included")
	func validAddress() {
		let legacy = ConnectionInfo(serverPublicKey: NodePrivateKey().publicKey, regionID: 10).address.text
		#expect(Client.isValidAddress(legacy))
		// Go's cmd/tailcat TestClassifyTailcatAddrArg fixture.
		#expect(Client.isValidAddress("tcomFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH2FpCg"))
		#expect(throws: TailcatError.legacyAddress) { try Client(address: legacy) }
		for invalid in ["", "tc", "server.example.com", "tc-server", String(legacy.dropLast(4)), legacy + "."] {
			#expect(!Client.isValidAddress(invalid), "\(invalid)")
		}
	}

	@Test("TestWireFieldNames")
	func wireFieldNames() {
		let names = ConnectionInfo.wireFields + RelayRegion.wireFields + RelayNode.wireFields
		// "i" (RegionID) is the one name shared by all three structs, as in Go.
		#expect(Set(names).count == names.count - 2)
		#expect(
			Set(names) == ["p", "k", "q", "y", "r", "i", "c", "m", "N", "n", "h", "t", "4", "6", "s", "d", "x"]
		)
	}

	@Test("TestWireRegionRoundTrip")
	func wireRegionRoundTrip() throws {
		let region = RelayRegion(
			regionID: 10,
			regionCode: "sea",
			regionName: "Seattle",
			nodes: [
				RelayNode(
					name: "10b",
					regionID: 10,
					hostName: "derp10b.tailscale.com",
					certName: "cert.example.com",
					ipv4: "192.73.240.161",
					ipv6: "2607:f740:f::a01",
					stunPort: 3478,
					derpPort: 8443
				),
				RelayNode(name: "10s", regionID: 10, hostName: "stun-only.tailscale.com", stunOnly: true),
				RelayNode(
					name: "custom",
					hostName: "my-derp.example.com",
					ipv6: "none",
					stunPort: -1,
					insecureForTests: true
				),
			]
		)
		let back = try ConnectionInfo(
			parsing: ConnectionInfo(serverPublicKey: Self.goldenKey, regions: [region]).address
		)
		#expect(back.regions.count == 1)
		#expect(back.regions[0].nodes.map(\.hostName) == ["derp10b.tailscale.com", "my-derp.example.com"])
		#expect(back.regions[0].nodes[0].certName == "cert.example.com")
		#expect(back.regions[0].nodes[1].stunPort == -1)
		#expect(back.regions[0].nodes[1].insecureForTests)
	}

	@Test("tcAddrForKey uses the Tailscale ULA prefix and 80 key bits")
	func tunnelAddress() {
		let key = NodePublicKey(bytes: InlineArray { UInt8($0 + 1) })
		#expect(
			key.tailcatAddress == .v6([0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
		)
	}
}

@Suite("tailcat meow")
struct MeowPacketTests {
	static func ping() -> MeowPacket {
		.ping(node: NodePrivateKey().publicKey, disco: DiscoPrivateKey().publicKey)
	}

	@Test("TestMeowPingRoundTrip")
	func pingRoundTrip() {
		let ping = Self.ping()
		let bytes = ping.bytes
		let magic = MeowPacket.hasMagic(bytes.span)
		let parsed = MeowPacket(bytes.span)
		#expect(magic)
		#expect(parsed == ping)
	}

	@Test("TestMeowedRoundTrip")
	func meowedRoundTrip() {
		let bytes = MeowPacket.pong.bytes
		let magic = MeowPacket.hasMagic(bytes.span)
		let parsed = MeowPacket(bytes.span)
		#expect(magic)
		#expect(parsed == .pong)
	}

	@Test(
		"TestIsMeowPacket",
		arguments: [
			([UInt8](), false), (Array("meo".utf8), false), (Array("meow".utf8), true),
			(Array("woem\u{1}".utf8), false), ([1, 0, 0, 0], false), ([0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac], false),
			(ping().bytes, true), (MeowPacket.pong.bytes, true),
		]
	)
	func isMeowPacket(packet: [UInt8], expected: Bool) {
		let magic = MeowPacket.hasMagic(packet.span)
		#expect(magic == expected)
	}

	@Test(
		"TestIsMeowedPacket",
		arguments: [
			([UInt8](), false), (Array("meow".utf8), false), (MeowPacket.pong.bytes, true),
			(Array("meow\u{1}".utf8), false), (Array("meow\u{3}".utf8), false), (Array("woem\u{2}".utf8), false),
			(MeowPacket.pong.bytes + [0xff], true),
		]
	)
	func isMeowedPacket(packet: [UInt8], expected: Bool) {
		let parsed = MeowPacket(packet.span)
		#expect((parsed == .pong) == expected)
	}

	@Test("TestParseMeowPingMalformed")
	func parseMeowPingMalformed() {
		let full = Self.ping().bytes
		let zeroDisco = MeowPacket.ping(
			node: NodePrivateKey().publicKey,
			disco: DiscoPublicKey(bytes: .init(repeating: 0))
		).bytes
		#expect(zeroDisco.count == 69)
		for packet in [Array("meow".utf8), Array("meow\u{1}".utf8), Array("meow\u{7f}".utf8) + full[5...], zeroDisco] {
			if case .ping = MeowPacket(packet.span) {
				Issue.record("accepted \(packet)")
			}
		}
		for length in 0..<full.count {
			if case .ping = MeowPacket(Array(full.prefix(length)).span) {
				Issue.record("accepted a \(length)-byte prefix")
			}
		}
	}

	@Test("TestParseMeowPingTrailingBytes")
	func parseMeowPingTrailingBytes() {
		let ping = Self.ping()
		let bytes = ping.bytes + Array("xyz".utf8)
		let parsed = MeowPacket(bytes.span)
		#expect(parsed == ping)
	}
}

@Suite("Tailcat CBOR nesting")
struct CBORNestingTests {
	/// fxamacker v2.9.3 counts each directly nested tag after the first as a level,
	/// sharing the 32-level limit with arrays and maps.
	@Test(
		"Tag chains share the nesting limit",
		arguments: [(0, 33, true), (0, 34, false), (1, 32, true), (1, 33, false)]
	)
	func tagChains(arrays: Int, tags: Int, accepted: Bool) {
		let bytes = [UInt8](repeating: 0x81, count: arrays) + [UInt8](repeating: 0xc6, count: tags) + [0x01]
		if accepted {
			#expect(throws: Never.self) { _ = try CBORItem(decoding: bytes.span) }
		} else {
			#expect(throws: CBORError.nestingTooDeep) { _ = try CBORItem(decoding: bytes.span) }
		}
	}

	/// Each tag head is one byte, so an address could otherwise recurse once per byte.
	@Test("A long tag chain is rejected without recursion")
	func longTagChain() {
		let bytes = [UInt8](repeating: 0xc6, count: 100_000) + [0x01]
		#expect(throws: CBORError.nestingTooDeep) { _ = try CBORItem(decoding: bytes.span) }
	}
}
