// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 wgengine/magicsock/endpoint.go: `send` and `discoPing` return
// `errExpired` for an expired peer.
import BART
@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Control
@testable import Dataplane

@Suite("Expired peers in the dataplane")
struct PeerRuntimeExpiryTests {
	@Test("An expired peer gets no route, even over a path chosen for it")
	func expiredPeerHasNoRoute() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(1)
		node.expired = true
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		await runtime.updateDERPTransports([1: UnderlayTransportID(1)])
		let id = try #require(await runtime.peerID(.controlID(1)))
		let direct = UnderlayDestination(transport: UnderlayTransportID(9), endpoint: node.key)
		// A direct path adopted from discovery must not carry data either.
		_ = await runtime.withPeerWork(id) { token in
			await runtime.selectUnderlay(direct, for: token)
		}
		#expect(await runtime.underlayRoute(id) == nil)
		for address in node.addresses.map(\.ip.address) {
			#expect(await runtime.outboundAction(address) == nil)
		}

		// Control lifting the flag (an extended key) restores the route.
		node.expired = false
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		#expect(await runtime.underlayRoute(id) != nil)
		for address in node.addresses.map(\.ip.address) {
			#expect(await runtime.outboundAction(address) == .wireguard(id))
		}
	}
}
