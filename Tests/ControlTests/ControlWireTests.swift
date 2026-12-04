// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import PlatformFoundation
import Testing

/// Structural JSON equality for reference fixtures; raw precision is tested separately.
indirect enum ControlTestJSON: Decodable, Equatable {
	case null
	case bool(Bool)
	case string(String)
	case number(Double)
	case array([Self])
	case object([String: Self])

	init(from decoder: any Decoder) throws {
		let c = try decoder.singleValueContainer()
		if c.decodeNil() {
			self = .null
		} else if let x = try? c.decode(Bool.self) {
			self = .bool(x)
		} else if let x = try? c.decode(String.self) {
			self = .string(x)
		} else if let x = try? c.decode(Double.self) {
			self = .number(x)
		} else if let x = try? c.decode([Self].self) {
			self = .array(x)
		} else {
			self = try .object(c.decode([String: Self].self))
		}
	}
}

@Suite("Control Go wire policy")
struct ControlWireTests {
	@Test(
		"Pinned Go acceptance and selected decoded values",
		arguments: ControlGoFixtures.cases.indices
	)
	func goOracle(_ index: Int) throws {
		let (kind, input, expected) = ControlGoFixtures.cases[index]

		func snapshot(_ text: String) throws -> [String] {
			switch kind {
			case "map":
				let v = try MapResponse.decodeFixture(text)
				return [
					String(v.seq), v.node?.name ?? "", String(v.node?.id ?? 0),
					String(describing: v.peersRemoved ?? []), String(v.onlineChange.values[1] ?? false),
					String(v.onlineChange.values[2] ?? false),
					v.packetFilters.keys.sorted().joined(separator: ","),
					(v.dnsConfig?.routes.keys.sorted() ?? []).joined(separator: ","),
				]
			case "node":
				let v = try Node.decodeFixture(text)
				return [
					String(v.id), v.name, String(v.homeDerp), String(v.cap.rawValue), v.created.text,
					v.hostInfo.ipnVersion, v.hostInfo.os,
					v.capMap.values.keys.sorted().joined(separator: ","),
					v.capMap.values["x"]?.map(\.text).joined(separator: ",") ?? "",
					String(describing: v.keySignature?.bytes ?? []),
				]
			case "request":
				let v = try MapRequest.decodeFixture(text)
				return [
					String(v.version.rawValue), v.hostInfo?.hostname ?? "",
					String(describing: v.endpoints.map(\.type.rawValue)),
					v.hardwareAttestationKeySignatureTimestamp?.text ?? "",
				]
			case "register":
				let v = try RegisterRequest.decodeFixture(text)
				return [
					String(v.version.rawValue), v.auth?.authKey ?? "", String(v.ephemeral),
					v.signatureType.rawValue,
					String(describing: v.nodeKeySignature?.bytes ?? []),
				]
			case "response":
				let v = try RegisterResponse.decodeFixture(text)
				return [
					String(v.machineAuthorized), v.authUrl,
					String(describing: v.nodeKeySignature?.bytes ?? []),
				]
			case "filter":
				let v = try FilterRule.decodeFixture(text)
				return [
					String(v.srcIPs.count), String(v.dstPorts?.count ?? 0), String(v.capGrant?.count ?? 0),
					v.capGrant?.first?.peerCaps["x"]?.first?.text ?? "",
				]
			default:
				let v = try HostInfo.decodeFixture(text)
				return [
					v.tpm?.manufacturer ?? "", String(v.tpm?.model ?? 0), String(v.tpm?.firmwareVersion ?? 0),
					String(v.netInfo?.workingIpv6 ?? false), String(v.netInfo?.derpLatency?["1-v4"] ?? 0),
				]
			}
		}

		if let expected {
			let actual = try snapshot(input)
			let oracle = try snapshot(expected)
			#expect(actual == oracle, "Go case \(index): \(input)")
		} else {
			#expect(throws: ControlJSONError.invalidJSON) { try snapshot(input) }
		}
	}

	@Test("Missing, null, and empty incremental collections")
	func collectionPresence() throws {
		let absent = try MapResponse.decodeFixture("{}")
		let null = try MapResponse.decodeFixture(#"{"Peers":null,"PacketFilter":null}"#)
		let empty = try MapResponse.decodeFixture(
			#"{"Peers":[],"PacketFilter":[],"PacketFilters":{"delete":null,"empty":[]}}"#
		)
		#expect(absent.peers == nil && null.peers == nil)
		#expect(empty.peers?.isEmpty == true && empty.packetFilter?.isEmpty == true)
		#expect(empty.packetFilters.keys.contains("delete"))
		#expect(empty.packetFilters["delete"]! == nil)
		#expect(empty.packetFilters["empty"]??.isEmpty == true)
		let encoded = try ControlJSON.encode(empty)
		let roundtrip = try ControlJSON.decode(MapResponse.self, from: encoded.span)
		#expect(roundtrip.peers?.isEmpty == true && roundtrip.packetFilter?.isEmpty == true)
	}

	@Test("Opaque capabilities retain exact numbers and owned bytes")
	func rawCapabilities() throws {
		let fragment =
			#"{"integer":184467440737095516160000,"exponent":1e10000,"text":"placeholder","nested":[null,true]}"#
		var input = Array((#"{"CapMap":{"future":["# + fragment + "]}}").utf8)
		let node = try ControlJSON.decode(Node.self, from: input.span)
		input = [0]
		let raw = try #require(node.capMap.values["future"]?.first)
		#expect(raw.text == fragment)
		let encoded = try ControlJSON.encode(node)
		#expect(String(decoding: encoded, as: UTF8.self).contains(fragment))
		let roundtrip = try ControlJSON.decode(Node.self, from: encoded.span)
		#expect(roundtrip.capMap == node.capMap)
		let rawEncoded = try ControlJSON.encode(raw)
		#expect(rawEncoded == Array(fragment.utf8))
	}

	@Test("Field folding, null scalars, duplicate errors and nested merging")
	func duplicateFields() throws {
		let v = try MapResponse.decodeFixture(
			#"{"ſeq":1,"SEQ":2,"Seq":null,"Node":{"ID":1},"Node":{"Name":"merged"}}"#
		)
		#expect(v.seq == 2 && v.node?.id == 1 && v.node?.name == "merged")
		let n = try Node.decodeFixture(
			#"{"Cap":130,"CAP":null,"Created":"2026-10-11T00:00:00Z","Created":null}"#
		)
		#expect(n.cap == .v130 && n.created.text == "2026-10-11T00:00:00Z")
		#expect(throws: ControlJSONError.invalidJSON) {
			try Node.decodeFixture(#"{"ID":1.0,"ID":2}"#)
		}
		let map = try Node.decodeFixture(#"{"CapMap":{"x":[1]},"CapMap":null,"CapMap":{"y":[]}}"#)
		#expect(map.capMap.values.keys.sorted() == ["y"])
	}

	@Test("Capability vocabulary does not change advertised current version")
	func capabilityVersion() throws {
		#expect(CapabilityVersion.current == .v152)
		#expect(CapabilityVersion.v148.rawValue == 148)
		#expect(CapabilityVersion(version: 2) == nil && CapabilityVersion(version: 35) == nil)
		#expect(CapabilityVersion(version: 149)?.rawValue == 149)
		#expect(RegisterRequest().version == .v152 && MapRequest().version == .v152)
		#expect(try MapRequest.decodeFixture("{}").version.rawValue == 0)
	}

	@Test("Request wire spelling, base64, and credential redaction")
	func requestEncoding() throws {
		var request = RegisterRequest()
		request.auth = RegisterAuth(authKey: "public-test-secret")
		request.hostinfo.os = "linux"
		request.hostinfo.ipnVersion = "swift"
		request.hostinfo.sshHostKeys = ["ssh-ed25519 public"]
		request.nodeKeySignature = JSONBytes([0, 1, 2, 3, 255])
		let text = try String(decoding: ControlJSON.encode(request), as: UTF8.self)
		#expect(text.contains(#""Hostinfo""#) && text.contains(#""IPNVersion":"swift""#))
		#expect(text.contains(#""sshHostKeys""#) && text.contains(#""NodeKeySignature":"AAECA/8=""#))
		#expect(!text.contains("Ephemeral"))
		#expect(String(describing: request.auth!).contains("redacted"))
		#expect(!String(reflecting: request.auth!).contains("public-test-secret"))
		#expect(!String(reflecting: request).contains("public-test-secret"))
	}

	@Test("Null followed by a duplicate scalar and Go byte-array input")
	func nullThenValue() throws {
		let node = try Node.decodeFixture(
			#"{"ID":null,"ID":7,"Cap":null,"Cap":130,"KeySignature":[0,1,2,3,255]}"#
		)
		#expect(node.id == 7 && node.cap == .v130)
		#expect(node.keySignature?.bytes == [0, 1, 2, 3, 255])
		#expect(throws: ControlJSONError.invalidJSON) {
			try Node.decodeFixture(#"{"KeySignature":[256]}"#)
		}
		#expect(throws: ControlJSONError.invalidJSON) {
			try Node.decodeFixture(#"{"KeySignature":[1.0]}"#)
		}
	}

	@Test("Unknown ping vocabulary survives a map update")
	func futurePing() throws {
		let map = try MapResponse.decodeFixture(
			#"{"PingRequest":{"Types":"disco,future-probe"}}"#
		)
		#expect(map.pingRequest?.types.map(\.rawValue) == ["disco", "future-probe"])
		let bytes = try ControlJSON.encode(map)
		let roundtrip = try ControlJSON.decode(MapResponse.self, from: bytes.span)
		#expect(roundtrip.pingRequest?.types == map.pingRequest?.types)
	}

	@Test("Hardware attestation public point validation")
	func hardwareKey() throws {
		let point =
			"hwattestpub:046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
		let key = try HardwareAttestationPublicKey(point)
		#expect(key.text == point)
		#expect(throws: ControlJSONError.invalidJSON) {
			try HardwareAttestationPublicKey("hwattestpub:04" + String(repeating: "0", count: 128))
		}
		#expect(throws: ControlJSONError.invalidJSON) { try HardwareAttestationPublicKey("AAECA/8=") }
	}

	@Test("RFC3339 nanoseconds survive encoding")
	func timestamps() throws {
		for text in [
			"2026-02-30T00:00:00Z", "2026-10-11T24:00:00Z", "2026-10-11T00:00:60Z", "2026-10-11T00:00:00",
			"2026-10-11 00:00:00Z",
		] {
			#expect(throws: ControlJSONError.invalidJSON) { try ControlTimestamp(text) }
		}
		for text in [
			"0001-01-01T00:00:00Z", "2026-10-11T12:34:56.123456789Z", "2026-10-11T12:34:56+05:30",
		] {
			let timestamp = try ControlTimestamp(text)
			let encoded = try ControlJSON.encode(timestamp)
			let roundtrip = try ControlJSON.decode(ControlTimestamp.self, from: encoded.span)
			#expect(roundtrip == timestamp)
		}
	}

	@Test("Invalid addresses and minimal range coverage")
	func addresses() throws {
		for text in [
			"1.2.3", "01.2.3.4", "256.1.1.1", "1::2::3", ":::1", "+1.2.3.4", "::ffff:999.1.1.1",
		] {
			#expect(throws: ControlJSONError.invalidJSON) { try IPAddressText(text) }
		}
		#expect(try IPAddressText("::ffff:192.0.2.1").text == "::ffff:192.0.2.1")
		#expect(try IPRange("::1-::").prefixes.isEmpty)
		#expect(
			try IPRange("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").prefixes == [IPPrefixText("::/0")]
		)
		for start in 0..<64 {
			for end in start..<64 {
				let range = try IPRange("10.0.0.\(start)-10.0.0.\(end)")
				var next = UInt128(0x0a00_0000 + start)
				for prefix in range.prefixes {
					#expect(prefix.ip.number == next)
					let size = UInt128(1) << (32 - Int(prefix.length))
					#expect(prefix.ip.number % size == 0)
					next += size
				}
				#expect(next == UInt128(0x0a00_0000 + end + 1))
			}
		}
	}
}

@Suite("ts_peercapability")
struct PeerCapabilityTests {
	@Test("test::improper_url") func improperURL() {
		#expect(PeerCapability.relay.url != nil)
	}

	@Test("test::split") func split() {
		#expect(PeerCapability.ingress.parts?.domain == "tailscale.com")
		#expect(PeerCapability.ingress.parts?.capability == "cap/ingress")
		#expect(PeerCapability.relay.parts?.capability == "cap/relay")
		#expect(PeerCapability("abc").parts == nil)
	}

	@Test("Name::split (Rustdoc)") func splitExample() {
		#expect(PeerCapability("tailscale.com/cap/relay").parts?.capability == "cap/relay")
		#expect(PeerCapability("https://tailscale.com/cap/tsidp").parts?.capability == "cap/tsidp")
		#expect(PeerCapability("improper_cap_name").parts == nil)
	}

	@Test("peercap (Rustdoc)") func namedConstant() {
		#expect(PeerCapability("https://my_peercap.com") == PeerCapability("https://my_peercap.com"))
	}
}

extension ControlValue {
	static func decodeFixture(_ text: String) throws(ControlJSONError) -> Self {
		try ControlJSON.decode(Self.self, from: Array(text.utf8).span)
	}
}
