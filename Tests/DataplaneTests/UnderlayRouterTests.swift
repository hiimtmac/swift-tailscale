// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs b44db0da2dc2, ts_dataplane/src/underlay_router/outbound.rs.
import Compatibility
import Dataplane
import Testing
import Transport

private struct DummyEndpoint: Hashable, Sendable {
	let value: String
}

@Suite("ts_dataplane::underlay_router::outbound::tests")
struct UnderlayRouterTests {
	@Test("test_outbound_underlay")
	func outbound() {
		let a = UnderlayDestination(
			transport: UnderlayTransportID(6),
			endpoint: DummyEndpoint(value: "abc")
		)
		let b = UnderlayDestination(
			transport: UnderlayTransportID(5),
			endpoint: DummyEndpoint(value: "def")
		)
		let c = UnderlayDestination(
			transport: UnderlayTransportID(6),
			endpoint: DummyEndpoint(value: "ghi")
		)
		let e = UnderlayDestination(
			transport: UnderlayTransportID(7),
			endpoint: DummyEndpoint(value: "jkl")
		)
		var router = OutboundUnderlayRouter<DummyEndpoint>()
		router.routes = [PeerID(1): a, PeerID(2): b, PeerID(3): c, PeerID(5): e]
		var inputs = UniqueArray<PacketBatch<PeerID>>()
		let payloads = [
			["foo", "bar"], ["qux", "xyzzy"], ["frobozz", "zork"], ["frotz", "get lamp"],
		]
		for i in payloads.indices {
			inputs.append(
				PacketBatch(
					destination: PeerID(UInt32(i + 1)),
					packets: packets(payloads[i].map { Array($0.utf8) })
				)
			)
		}
		let result = router.route(inputs)
		#expect(
			result.contents() == [
				a: payloads[0].map { Array($0.utf8) },
				b: payloads[1].map { Array($0.utf8) },
				c: payloads[2].map { Array($0.utf8) },
			]
		)
	}

	@Test("Retried hybrid initiations are mirrored to the relay route; other packets are not")
	func mirrorsHybridRetries() {
		let direct = UnderlayDestination(transport: UnderlayTransportID(1), endpoint: DummyEndpoint(value: "udp"))
		let relay = UnderlayDestination(transport: UnderlayTransportID(2), endpoint: DummyEndpoint(value: "derp"))
		var retry = [UInt8](repeating: 0, count: 1348)
		retry[0] = 1
		retry[3] = 0x80
		var first = retry
		first[3] = 0
		var classic = [UInt8](repeating: 0, count: 148)
		classic[0] = 1
		classic[3] = 0x80
		let data = Array("data".utf8)
		var router = OutboundUnderlayRouter<DummyEndpoint>()
		router.routes = [PeerID(1): direct, PeerID(2): relay]
		router.mirrorRoutes = [PeerID(1): relay]
		func batches() -> UniqueArray<PacketBatch<PeerID>> {
			var inputs = UniqueArray<PacketBatch<PeerID>>()
			inputs.append(PacketBatch(destination: PeerID(1), packets: packets([retry, first, classic, data])))
			inputs.append(PacketBatch(destination: PeerID(2), packets: packets([retry])))
			return inputs
		}
		#expect(
			router.routeMirroringRetries(batches()).contents() == [
				direct: [retry, first, classic, data],
				// Peer 2's selected route is already the relay: no copy.
				relay: [retry, retry],
			]
		)
		// Ordinary routing never mirrors.
		#expect(router.route(batches()).contents() == [direct: [retry, first, classic, data], relay: [retry]])
	}

	// DX6: Go sends to bestAddr and DERP while trustBestAddrUntil has lapsed
	// after a disco key change.
	@Test("An untrusted peer's packets also go to its relay route on both send paths")
	func mirrorsUntrustedPeers() {
		let direct = UnderlayDestination(transport: UnderlayTransportID(1), endpoint: DummyEndpoint(value: "udp"))
		let relay = UnderlayDestination(transport: UnderlayTransportID(2), endpoint: DummyEndpoint(value: "derp"))
		let data = Array("data".utf8)
		let other = Array("other".utf8)
		var router = OutboundUnderlayRouter<DummyEndpoint>()
		router.routes = [PeerID(1): direct, PeerID(2): direct]
		router.mirrorRoutes = [PeerID(1): relay, PeerID(2): relay]
		router.untrusted = [PeerID(1)]
		func batches() -> UniqueArray<PacketBatch<PeerID>> {
			var inputs = UniqueArray<PacketBatch<PeerID>>()
			inputs.append(PacketBatch(destination: PeerID(1), packets: packets([data])))
			inputs.append(PacketBatch(destination: PeerID(2), packets: packets([other])))
			return inputs
		}
		let expected = [direct: [data, other], relay: [data]]
		#expect(router.route(batches()).contents() == expected)
		#expect(router.routeMirroringRetries(batches()).contents() == expected)
		router.untrusted = []
		#expect(router.route(batches()).contents() == [direct: [data, other]])
	}
}
