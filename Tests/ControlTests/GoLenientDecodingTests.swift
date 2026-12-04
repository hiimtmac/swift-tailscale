// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Audit 1.7: values Go's tailcfg accepts at decode time must not reject a whole
// MapResponse. Go skips them later: ipn/ipnlocal/node_backend.go (extra
// records), net/netcheck/netcheck.go nodeAddrPort (STUN ports outside
// 0...65535 disable STUN), wgengine/filter/tailcfg.go MatchesFromFilterRules
// (an unparseable source or destination is skipped and logged).
import PacketFilter
import Testing

@testable import Control

@Suite("Go-lenient control decoding")
struct GoLenientDecodingTests {
	static func decode<T: ControlValue>(_ type: T.Type, _ json: String) throws -> T {
		try ControlJSON.decode(T.self, from: Array(json.utf8).span)
	}

	@Test("A malformed or mistyped A/AAAA extra record decodes as an ignored record")
	func extraRecords() throws {
		#expect(
			try Self.decode(DNSRecord.self, #"{"Name":"x","Type":"A","Value":"fd7a::1"}"#)
				== .other(name: "x", type: "A", value: "fd7a::1")
		)
		#expect(
			try Self.decode(DNSRecord.self, #"{"Name":"x","Value":"not-an-ip"}"#)
				== .other(name: "x", type: "", value: "not-an-ip")
		)
		let address = try IPAddressText("100.64.0.1")
		#expect(
			try Self.decode(DNSRecord.self, #"{"Name":"x","Value":"100.64.0.1"}"#) == .a(name: "x", address: address)
		)
	}

	@Test("A STUN port outside 0...65535 disables STUN for that node")
	func stunPorts() throws {
		#expect(try Self.decode(StunPort.self, "70000") == .disabled)
		#expect(try Self.decode(StunPort.self, "-5") == .disabled)
		#expect(try Self.decode(StunPort.self, "-1") == .disabled)
		#expect(try Self.decode(StunPort.self, "0") == .port(3478))
		#expect(try Self.decode(StunPort.self, "3479") == .port(3479))
	}

	@Test("An unparseable filter source or destination matches nothing; the rest of the rule stands")
	func filterEntries() throws {
		let range = try Self.decode(IPRange.self, #""not-a-range""#)
		#expect(range == .invalid("not-a-range"))
		#expect(range.prefixes.isEmpty)
		#expect(range.text == "not-a-range")
		let rule = try Self.decode(
			FilterRule.self,
			#"{"SrcIPs":["100.64.0.1","bogus"],"DstPorts":[{"IP":"junk","Ports":{"First":22,"Last":22}},{"IP":"100.64.0.2","Ports":{"First":80,"Last":80}}]}"#
		)
		let prefix = try IPPrefixText("100.64.0.1/32")
		#expect(rule.srcIPs == [.ipRange(.prefix(prefix)), .ipRange(.invalid("bogus"))])
		let network = try #require(rule.networkRule)
		#expect(network.src.pfxs.count == 1)
		#expect(network.dst.count == 2)
		#expect(network.dst[0].ips.isEmpty)
		#expect(network.dst[1].ips.count == 1)
		// The original text survives a round trip.
		let encoded = try ControlJSON.encode(rule)
		#expect(String(decoding: encoded, as: UTF8.self).contains("\"bogus\""))
	}
}
