// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
@testable import ControlNative
@testable import DataplaneNative
import Keys
import NIOCore
import Testing
import Transport
@testable import TransportNative
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("Multi-DERP control and routing integration", .timeLimit(.minutes(1)))
struct MultiDERPIntegrationTests {
	@Test(
		"Coalesced transport maps reach peer routes; control deltas retain regions and removals withdraw routes"
	)
	func maps() async throws {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock, firstTransportID: 10)
		let home = DERPHomeSelection()
		let fake = FakeDERP()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(1)
		node.homeDerp = 2
		let snapshot = try NetmapSnapshot.runtimeSnapshot([node])
		await runtime.apply(snapshot)
		let peer = try #require(await runtime.peerID(.stableID(node.stableId)))
		let (updates, update) = AsyncStream<[UInt32: UnderlayTransportID]>.makeStream()
		await relay.update(map: DerpMap.relayMap([1]))
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(
					home: home,
					connect: { work throws(MultiDERPError) in try await fake.connect(work) },
					onTransports: { map in
						await runtime.updateDERPTransports(map)
						update.yield(map)
					}
				)
			}
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .milliseconds(24))
			await relay.update(map: DerpMap.relayMap([1, 2]))
			await clock.advance(by: .milliseconds(1))
			var maps = updates.makeAsyncIterator()
			let first = await maps.next()
			#expect(first?.count == 2)
			#expect(await runtime.underlayRoute(peer)?.transport == first?[2])
			await relay.apply(
				ControlLifecycleUpdate(response: MapResponse(), snapshot: snapshot, replacesPrevious: false)
			)
			#expect(await relay.transports.count == 2)
			let remote = try! SocketAddress(ipAddress: "127.0.0.1", port: 443)
			await home.apply([RegionLatency(latency: .milliseconds(1), id: 2, connectedRemote: remote)])
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:2")
			var replacement = snapshot
			replacement.derpMap = DerpMap.relayMap([1])
			await relay.apply(
				ControlLifecycleUpdate(
					response: MapResponse(),
					snapshot: replacement,
					replacesPrevious: true
				)
			)
			#expect(await events.next() == "close:2")
			await clock.advance(by: .milliseconds(25))
			#expect(await maps.next()?.count == 1)
			#expect(await runtime.underlayRoute(peer) == nil)
		}
		#expect(await runtime.underlayRoute(peer) == nil)
	}
}

extension MultiDERPIntegrationTests {
	@Test("A real dataplane handshake batch opens the peer's relay and preserves packet bytes")
	func handshakeDispatch() async throws {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(2)
		node.homeDerp = 2
		node.addresses = try [IPPrefixText("100.0.0.2/32")]
		node.allowedIps = nil
		let snapshot = try NetmapSnapshot.runtimeSnapshot([node])
		await runtime.apply(snapshot)
		await relay.update(map: DerpMap.relayMap([1, 2]))
		await runtime.updateDERPTransports(relay.transports)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work)
				})
			}
			var output = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .seconds(1))
			let batches = exchange(&output.toPeers, with: .init()).takeBatches()
			#expect(batches.count == 1)
			let expected = MultiDERPIntegrationTests.handshakePayload(batches[0].packets[0])
			try await relay.send(batches[0])
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:2")
			#expect(await events.next() == "sent:2:1")
			let sent = try #require(await fake.packets[2]?.first)
			#expect(sent.peer == node.key)
			#expect(sent.payload == expected)
			#expect(await fake.starts == [2: 1])
		}
	}

	fileprivate static func handshakePayload(_ packet: borrowing Packet) -> ByteBuffer {
		var payload = ByteBuffer()
		payload.writeBytes(packet.bytes.bytes)
		return payload
	}
}
