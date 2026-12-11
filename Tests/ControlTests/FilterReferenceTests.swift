// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_packetfilter_serde at b44db0da2dc2cc4becd58d1337e81267cf426e17.
import Control
import PacketFilter
import PlatformFoundation
import Testing

@Suite("ts_packetfilter_serde")
struct FilterReferenceTests {
	func decode<T: ControlValue>(
		_ type: T.Type,
		_ text: String
	) throws -> T {
		try ControlJSON.decode(type, from: Array(text.utf8).span)
	}

	func roundTrip(_ json: String) throws -> FilterRule {
		let rule = try decode(FilterRule.self, json)
		let encoded = try ControlJSON.encode(rule)
		#expect(try ControlJSON.decode(FilterRule.self, from: encoded.span) == rule)
		let originalJSON = try JSONDecoder().decode(ControlTestJSON.self, from: Data(json.utf8))
		let encodedJSON = try JSONDecoder().decode(ControlTestJSON.self, from: Data(encoded))
		#expect(originalJSON == encodedJSON)
		return rule
	}

	@Test("filter_rule::test::empty_net_rule")
	func emptyNetwork() throws {
		let rule = try roundTrip(ControlFixtures.testEmptyDstPorts)
		#expect(rule.srcIPs.isEmpty)
		#expect(rule.dstPorts == [])
		#expect(rule.ipProto == FilterRule.defaultProtocols)
		#expect(rule.capGrant == nil)
	}

	@Test("filter_rule::test::empty_app_rule")
	func emptyApplication() throws {
		let rule = try roundTrip(ControlFixtures.testEmptyCapgrant)
		#expect(rule.srcIPs.isEmpty)
		#expect(rule.capGrant == [])
		#expect(rule.networkRule == nil)
	}

	private func expectedSources() throws -> [SrcIP] {
		try [
			"*", "100.100.100.100", "ffff::", "100.0.0.0/8", "ffff::/16",
			"ffef::-ffff::", "100.100.100.100-100.100.100.101", "cap:tailscale.com/zzz",
		].map(SrcIP.init)
	}

	@Test("filter_rule::test::cap_grant")
	func capabilityGrant() throws {
		let rule = try roundTrip(ControlFixtures.testCapGrant)
		#expect(try rule.srcIPs == expectedSources())
		let grants = try #require(rule.capGrant)
		#expect(grants.count == 2)
		for grant in grants {
			#expect(try grant.dsts == [IPPrefixText("123.123.0.0/16"), IPPrefixText("ffef::/24")])
		}
		#expect(grants[0].peerCaps["tailscale.com/abc"]?.map(\.text) == ["{}", "[]", #""abc""#])
		#expect(grants[1].peerCaps["tailscale.com/xyz"] == [])
	}

	@Test("filter_rule::test::dst_ports")
	func destinations() throws {
		let rule = try roundTrip(ControlFixtures.testDstPorts)
		#expect(try rule.srcIPs == expectedSources())
		#expect(rule.ipProto.map(\.rawValue) == [1, 3, 12, 32, 128, -41239, 103_845_812, 0])
		#expect(
			try rule.dstPorts == [
				DstPort(ip: IPRange("1.2.3.4"), ports: PortRange(first: 32, last: 128)),
				DstPort(ip: IPRange("0.0.0.0/0"), ports: PortRange(first: 80, last: 80)),
				DstPort(ip: IPRange("1::-2::"), ports: PortRange(first: 1, last: 65535)),
				DstPort(ip: .wildcard, ports: PortRange(first: 312, last: 4000)),
			]
		)
	}

	@Test("cap_grant::test::deserialize_cap_map")
	func capMap() throws {
		let grant = try decode(CapGrant.self, ControlFixtures.grantTestCapMap)
		#expect(grant.dsts.isEmpty)
		#expect(grant.peerCaps.keys.sorted() == ["a", "b"])
		#expect(grant.peerCaps["a"] == [])
		#expect(
			grant.peerCaps["b"]?.map(\.text) == [
				#""some value""#, "null", "12", "1234.5678", "false", "{}", "[]",
			]
		)
	}

	@Test("cap_grant::test::deserialize_caps")
	func caps() throws {
		let grant = try decode(CapGrant.self, ControlFixtures.grantTestCaps)
		#expect(grant.dsts.isEmpty)
		#expect(grant.peerCaps == ["c": [], "d": []])
	}

	@Test("cap_grant::test::deserialize_caps_and_cap_map")
	func capsAndMap() throws {
		let grant = try decode(CapGrant.self, ControlFixtures.grantTestBoth)
		#expect(grant.dsts.isEmpty)
		#expect(try grant.peerCaps == ["a": [], "b": [RawJSON(#""some value""#)], "c": [], "d": []])
	}

	@Test("ip_range::test::valid_src_ip")
	func validSource() throws {
		#expect(try IPRange("127.0.0.1") == .prefix(IPPrefixText("127.0.0.1/32")))
		#expect(try IPRange("1.0.0.0/8") == .prefix(IPPrefixText("1.0.0.0/8")))
		#expect(try IPRange("*") == .wildcard)
	}

	@Test("ip_range::test::invalid_src_ip")
	func invalidSource() {
		#expect(throws: ControlJSONError.invalidJSON) { try IPRange("abcdef") }
	}

	@Test("ip_range::test::mismatched_ip_kinds")
	func mismatchedFamilies() {
		#expect(throws: ControlJSONError.invalidJSON) { try IPRange("127.0.0.1-ffef::") }
	}

	@Test("ip_range::test::sanity_check_weird_range")
	func unusualRange() throws {
		#expect(try IPRange("1.2.3.4-2.3.4.5").prefixes.count == 24)
	}

	@Test("srcip::test::valid_cap")
	func validCap() throws {
		#expect(try SrcIP("cap:abc") == .nodeCap("abc"))
	}

	@Test("srcip::test::invalid_src_ip")
	func invalidSrcIP() {
		#expect(throws: ControlJSONError.invalidJSON) { try SrcIP("abcdef") }
	}

	@Test("ip_range::test::roundtrip")
	func roundtripProperty() throws {
		var state: UInt64 = 0x5a17_92d6_4823_0311
		for index in 0..<4096 {
			state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
			let first = IPAddressText(
				number: UInt128(state) << 64 | UInt128(state ^ 0x35ab),
				isIPv4: index % 2 == 0
			)
			let last = IPAddressText(number: first.number | UInt128(state & 0xffff), isIPv4: first.isIPv4)
			let range: IPRange
			switch index % 3 {
			case 0: range = .wildcard
			case 1:
				range = .prefix(IPPrefixText(ip: first, length: UInt8(index % first.bitCount)).truncated)
			default: range = .range(first, last)
			}
			#expect(try IPRange(range.text) == range)
		}
	}

	@Test("ip_range::IpRange::iter_prefixes (Rustdoc)")
	func prefixExamples() throws {
		#expect(try IPRange("127.0.0.1-127.0.0.1").prefixes == [IPPrefixText("127.0.0.1/32")])
		#expect(try IPRange("0.0.0.0-255.255.255.255").prefixes == [IPPrefixText("0.0.0.0/0")])
		#expect(try IPRange("1.2.3.4-2.3.4.5").prefixes.count == 24)
	}
}
