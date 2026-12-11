// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs b44db0da2dc2, ts_dataplane/src/overlay_router.
import BART
import Dataplane
import Testing
import Transport

@Suite("ts_dataplane::overlay_router")
struct OverlayRouterTests {
	@Test("outbound::tests::test_outbound_overlay")
	func outbound() {
		let peerA = PeerID(0)
		let peerB = PeerID(1)
		let magicDNS = OverlayTransportID(42)
		var routes = Table<OutboundOverlayRouter.Action>()
		routes.insert(IPPrefix(.v4([1, 2, 3, 4]), length: 32), .wireguard(peerA))
		routes.insert(IPPrefix(.v4([2, 3, 4, 0]), length: 24), .wireguard(peerB))
		routes.insert(IPPrefix(.v4([100, 100, 100, 100]), length: 32), .loopback(magicDNS))
		var router = OutboundOverlayRouter()
		let previous = router.replaceRoutes(routes)
		#expect(previous.count4 == 0)
		#expect(previous.count6 == 0)
		let a = v4Packet([1, 2, 3, 4], "for peer A")
		let b = v4Packet([2, 3, 4, 15], "for peer B")
		let dns = v4Packet([100, 100, 100, 100], "for magicdns")
		let dropped = v4Packet([8, 8, 8, 8], "dropped")
		let result = router.route(packets([a, b, dns, dropped]))
		#expect((result.toWireguard).contents() == [peerA: [a], peerB: [b]])
		#expect((result.loopback).contents() == [magicDNS: [dns]])
	}

	@Test("inbound::tests::test_inbound_overlay")
	func inbound() {
		var routes = Table<InboundOverlayRouter.Action>()
		routes.insert(IPPrefix(.v4([1, 2, 3, 4]), length: 32), .toOverlay(OverlayTransportID(1)))
		routes.insert(IPPrefix(.v4([2, 3, 4, 0]), length: 24), .toOverlay(OverlayTransportID(2)))
		routes.insert(IPPrefix(.v4([2, 3, 4, 5]), length: 32), .drop)
		var router = InboundOverlayRouter()
		let previous = router.replaceRoutes(routes)
		#expect(previous.count4 == 0)
		#expect(previous.count6 == 0)
		let inputs = [
			v4Packet([1, 2, 3, 4], "for transport 1"),
			v4Packet([2, 3, 4, 1], "for transport 2"),
			v4Packet([2, 3, 4, 5], "drop"),
			v4Packet([2, 3, 4, 10], "for transport 2"),
		]
		let result = router.route(packets(inputs))
		#expect(
			result.contents() == [
				OverlayTransportID(1): [inputs[0]], OverlayTransportID(2): [inputs[1], inputs[3]],
			]
		)
	}
}
