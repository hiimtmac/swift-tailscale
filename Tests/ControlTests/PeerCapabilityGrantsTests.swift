// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.104.5 wgengine/filter/filter_test.go (TestPeerCaps),
// with value, named-filter and session-profile cases for the netmap state.
import Testing

@testable import Control

@Suite("wgengine/filter capability grants")
struct PeerCapabilityGrantsTests {
	@Test(
		"TestPeerCaps",
		arguments: [
			("1.2.3.4", "2.4.5.5", ["is_ipv4"]),
			("1::1", "2::2", ["is_ipv6"]),
			("100.199.1.2", "100.200.3.4", ["is_ipv4", "some_super_admin"]),
			("100.198.1.2", "100.200.3.4", ["is_ipv4"]),
			("100.199.1.2", "100.201.3.4", ["is_ipv4"]),
		]
	)
	func peerCaps(source: String, destination: String, expected: [String]) throws {
		let state = try Self.state(
			#"""
			{"PacketFilter":[
			 {"SrcIPs":["*"],"CapGrant":[{"Dsts":["0.0.0.0/0"],"Caps":["is_ipv4"]}]},
			 {"SrcIPs":["*"],"CapGrant":[{"Dsts":["::/0"],"Caps":["is_ipv6"]}]},
			 {"SrcIPs":["100.199.0.0/16"],"CapGrant":[{"Dsts":["100.200.0.0/16"],"Caps":["some_super_admin"]}]}
			]}
			"""#
		)
		let granted = try state.snapshot.capabilityGrants.capabilities(
			from: IPAddressText(source).address,
			to: IPAddressText(destination).address
		)
		#expect(granted.keys.sorted() == expected)
	}

	@Test("Values of one capability join in ruleset-name and rule order")
	func values() throws {
		let state = try Self.state(
			#"""
			{"PacketFilters":{
			 "b":[{"SrcIPs":["100.64.0.2"],"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{"x.com/cap/a":[{"n":2}]}}]}],
			 "a":[{"SrcIPs":["100.64.0.0/24"],"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{"x.com/cap/a":[{"n":1}],"x.com/cap/b":null}}]}]
			}}
			"""#
		)
		let granted = try state.snapshot.capabilityGrants.capabilities(
			from: IPAddressText("100.64.0.2").address,
			to: IPAddressText("100.64.0.1").address
		)
		#expect(granted == ["x.com/cap/a": [#"{"n":1}"#, #"{"n":2}"#], "x.com/cap/b": []])
	}

	@Test("Named updates replace and remove rulesets; a nil * clears them")
	func updates() throws {
		var state = try Self.state(
			#"{"PacketFilters":{"a":[{"SrcIPs":["*"],"CapGrant":[{"Dsts":["0.0.0.0/0"],"Caps":["one"]}]}]}}"#
		)
		let source = try IPAddressText("100.64.0.2").address
		let destination = try IPAddressText("100.64.0.1").address
		#expect(state.snapshot.capabilityGrants.capabilities(from: source, to: destination).keys.sorted() == ["one"])
		try Self.apply(#"{"PacketFilters":{"a":null}}"#, to: &state)
		#expect(state.snapshot.capabilityGrants.capabilities(from: source, to: destination).isEmpty)
		try Self.apply(
			#"{"PacketFilters":{"b":[{"SrcIPs":["*"],"CapGrant":[{"Dsts":["0.0.0.0/0"],"Caps":["two"]}]}]}}"#,
			to: &state
		)
		try Self.apply(#"{"PacketFilters":{"*":null}}"#, to: &state)
		#expect(state.snapshot.capabilityGrants.capabilities(from: source, to: destination).isEmpty)
	}

	@Test("Node-capability sources select network rules, not grants")
	func nodeCapabilitySources() throws {
		let state = try Self.state(
			#"{"PacketFilter":[{"SrcIPs":["cap:x.com/cap/node"],"CapGrant":[{"Dsts":["0.0.0.0/0"],"Caps":["c"]}]}]}"#
		)
		let granted = try state.snapshot.capabilityGrants.capabilities(
			from: IPAddressText("100.64.0.2").address,
			to: IPAddressText("100.64.0.1").address
		)
		#expect(granted.isEmpty)
	}

	@Test("User profiles accumulate for the session, as in Go's mapSession")
	func profiles() throws {
		var state = try Self.state(#"{"UserProfiles":[{"ID":7,"LoginName":"alice@example.com"}]}"#)
		try Self.apply(#"{"UserProfiles":[{"ID":8,"LoginName":"bob@example.com"}]}"#, to: &state)
		try Self.apply(#"{"UserProfiles":[{"ID":7,"LoginName":"alice@example.org"}]}"#, to: &state)
		#expect(state.snapshot.userProfiles[7]?.loginName == "alice@example.org")
		#expect(state.snapshot.userProfiles[8]?.loginName == "bob@example.com")
	}

	private static func state(_ json: String) throws -> NetmapState {
		var state = NetmapState()
		var initial = MapResponse()
		initial.node = Control::Node()
		try state.apply(initial, now: .zero)
		try apply(json, to: &state)
		return state
	}

	private static func apply(_ json: String, to state: inout NetmapState) throws {
		let bytes = Array(json.utf8)
		try state.apply(ControlJSON.decode(MapResponse.self, from: bytes.span), now: .zero)
	}
}
