// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Control

@Suite("Hybrid handshake peer selection")
struct HybridHandshakeSelectionTests {
	@Test(
		"Go's peerUsesHybridHandshakes: the peer reports version 152 or later without DisableHybridHandshakes",
		arguments: [
			(#"{"Cap":151}"#, false),
			(#"{"Cap":152}"#, true),
			(#"{"Cap":153,"CapMap":{"https://tailscale.com/cap/other":null}}"#, true),
			(#"{"Cap":152,"CapMap":{"https://tailscale.com/cap/disable-hybrid-handshakes":null}}"#, false),
			(#"{"Cap":152,"CapMap":{"https://tailscale.com/cap/disable-hybrid-handshakes":[]}}"#, false),
			// Go's HasCap reads only CapMap, not the legacy Capabilities list.
			(#"{"Cap":152,"Capabilities":["https://tailscale.com/cap/disable-hybrid-handshakes"]}"#, true),
			(#"{"CapMap":{}}"#, false),
		]
	)
	func selection(
		json: String,
		expected: Bool
	) throws {
		let node = try ControlJSON.decode(Node.self, from: Array(json.utf8).span)
		#expect(node.usesHybridHandshakes == expected)
	}

	@Test("Patches change the selection through the capability version and map")
	func patches() throws {
		var state = NetmapState()
		var initial = MapResponse()
		initial.node = Node()
		var peer = Node()
		peer.id = 1
		peer.cap = .v130
		initial.peers = [peer]
		try state.apply(initial, now: .zero)
		func selected() -> Bool? { state.snapshot.peers[1]?.usesHybridHandshakes }
		#expect(selected() == false)

		var upgrade = PeerChange()
		upgrade.nodeId = 1
		upgrade.cap = .hybridHandshakes
		var delta = MapResponse()
		delta.peersChangedPatch = [upgrade]
		try state.apply(delta, now: .zero)
		#expect(selected() == true)

		var optOut = PeerChange()
		optOut.nodeId = 1
		optOut.capMap = CapabilityMap([NodeCapability.disableHybridHandshakes.name: []])
		delta.peersChangedPatch = [optOut]
		try state.apply(delta, now: .zero)
		#expect(selected() == false)

		var optIn = PeerChange()
		optIn.nodeId = 1
		optIn.capMap = CapabilityMap()
		delta.peersChangedPatch = [optIn]
		try state.apply(delta, now: .zero)
		#expect(selected() == true)

		// A full peer entry replaces the patched one.
		peer.cap = .v151
		delta = MapResponse()
		delta.peersChanged = [peer]
		try state.apply(delta, now: .zero)
		#expect(selected() == false)
	}
}
