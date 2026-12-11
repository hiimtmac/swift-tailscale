// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior tests for ts_runtime peer/route/filter coordination at b44db0da2dc2.
import BART
@testable import DataplaneNative
import Keys
import PacketFilter
import Testing
import Transport
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("Peer runtime coordination")
struct PeerRuntimeTests {
	@Test("Netmaps replace indexes, tunnel peers, source ownership and reachable routes together")
	func updates() async throws {
		let clock = DataplaneClock()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(4),
			relayEndpoint: { $0 }
		)
		let node = try Control::Node.peerNode(2)
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.stableID(node.stableId)))
		#expect(await runtime.peer(by: .name("host2.tail0.ts.net..."))?.id == node.id)
		#expect(await runtime.sourceOwner(node.addresses[0].ip.address) == id)
		#expect(await runtime.tunnelKey(id) == node.key)
		#expect(await runtime.underlayRoute(id)?.transport == UnderlayTransportID(7))
		var changed = try Control::Node.peerNode(3)
		changed.stableId = node.stableId
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([changed]))
		#expect(await runtime.peerID(.stableID(node.stableId)) == id)
		#expect(await runtime.sourceOwner(node.addresses[0].ip.address) == nil)
		#expect(await runtime.tunnelKey(id) == changed.key)
		#expect(await runtime.peerID(.nodeKey(node.key)) == nil)
		#expect(await runtime.underlayRoute(id)?.endpoint == changed.key)
		await runtime.updateDERPTransports([:])
		#expect(await runtime.underlayRoute(id) == nil)
		// Source ownership is independent of underlay reachability.
		#expect(await runtime.sourceOwner(changed.addresses[0].ip.address) == id)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([]))
		#expect(await runtime.peerCount == 0)
		#expect(await runtime.tunnelKey(id) == nil)
		#expect(await runtime.sourceOwner(changed.addresses[0].ip.address) == nil)
	}

	@Test("Exit routes never claim sources; subnet routes follow the route policy", arguments: [false, true])
	func routePolicy(acceptsSubnetRoutes: Bool) async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 },
			routePolicy: PeerRoutePolicy(acceptsSubnetRoutes: acceptsSubnetRoutes)
		)
		var node = try Control::Node.peerNode(2)
		node.allowedIps = try node.addresses + ["0.0.0.0/0", "::/0", "10.2.0.0/16"].map(IPPrefixText.init)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.stableID(node.stableId)))
		#expect(await runtime.sourceOwner(node.addresses[0].ip.address) == id)
		#expect(try await runtime.sourceOwner(IPAddressText("8.8.8.8").address) == nil)
		#expect(try await runtime.sourceOwner(IPAddressText("2001:db8::1").address) == nil)
		let subnet = try await runtime.sourceOwner(IPAddressText("10.2.0.5").address)
		#expect(subnet == (acceptsSubnetRoutes ? id : nil))
	}

	@Test("A live route policy change rebuilds subnet routes; exit routes stay unused")
	func routePolicyUpdate() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 },
			routePolicy: PeerRoutePolicy(acceptsSubnetRoutes: false)
		)
		var node = try Control::Node.peerNode(2)
		node.allowedIps = try node.addresses + ["0.0.0.0/0", "10.2.0.0/16"].map(IPPrefixText.init)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.stableID(node.stableId)))
		let subnet = try IPAddressText("10.2.0.5").address
		#expect(await runtime.sourceOwner(subnet) == nil)
		await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: true))
		#expect(await runtime.sourceOwner(subnet) == id)
		#expect(try await runtime.sourceOwner(IPAddressText("8.8.8.8").address) == nil)
		#expect(await runtime.sourceOwner(node.addresses[0].ip.address) == id)
		await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false))
		#expect(await runtime.sourceOwner(subnet) == nil)
		#expect(await runtime.sourceOwner(node.addresses[0].ip.address) == id)
	}

	@Test("Duplicate and swapped node keys never reach the tunnel inconsistently")
	func conflictingKeys() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var a = try Control::Node.peerNode(1)
		var b = try Control::Node.peerNode(2)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([a, b]))
		let idA = try #require(await runtime.peerID(.stableID(a.stableId)))
		let idB = try #require(await runtime.peerID(.stableID(b.stableId)))
		swap(&a.key, &b.key)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([a, b]))
		#expect(await runtime.tunnelKey(idA) == a.key)
		#expect(await runtime.tunnelKey(idB) == b.key)
		#expect(await runtime.peerID(.nodeKey(a.key)) == idA)
		#expect(await runtime.peerID(.nodeKey(b.key)) == idB)
		// The lowest control ID keeps a duplicated key; the other peer is dropped.
		b.key = a.key
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([a, b]))
		#expect(await runtime.peerCount == 1)
		#expect(await runtime.tunnelKey(idA) == a.key)
		#expect(await runtime.tunnelKey(idB) == nil)
	}

	@Test("Removal drops queued handshakes, activity and late route results")
	func removal() async throws {
		let clock = PeerManualClock()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(2)
		node.addresses = try [IPPrefixText("100.0.0.2/32")]
		node.allowedIps = nil
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.controlID(2)))
		let sent = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
		#expect(Bool(!sent.toPeers.batches.isEmpty))
		#expect(await runtime.activePeers == [id])
		let peerKey = node.key
		let barrier = AsyncStream<PeerWorkToken>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				let completed = await runtime.withPeerWork(id) { token in
					barrier.continuation.yield(token)
					do { try await clock.sleep(for: .seconds(100)) } catch {}
					// Simulate a result delivered after cancellation has already begun.
					let accepted = await runtime.selectUnderlay(
						UnderlayDestination(transport: UnderlayTransportID(9), endpoint: peerKey),
						for: token
					)
					#expect(!accepted)
				}
				#expect(!completed)
			}
			var iterator = barrier.stream.makeAsyncIterator()
			_ = await iterator.next()
			await runtime.apply(try! NetmapSnapshot.runtimeSnapshot([]))
			await group.waitForAll()
		}
		#expect(await runtime.activePeers.isEmpty)
		#expect(await runtime.peerWorkCount == 0)
		#expect(await runtime.underlayRoute(id) == nil)
		#expect(await clock.pendingSleepCount == 0)
		await clock.advance(by: .seconds(120))
		let expired = try await runtime.processEvents(unixTime: .seconds(120))
		#expect(Bool(expired.batches.isEmpty))
	}

	@Test("Lookup waits for the first complete map and cancellation releases the waiter")
	func pendingLookup() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		await withTaskGroup(of: Void.self) { group in
			group.addTask { #expect(await runtime.peer(by: .name("missing")) == nil) }
			// A map may arrive before registration; either order must resolve correctly.
			await runtime.apply(try! NetmapSnapshot.runtimeSnapshot([]))
			await group.waitForAll()
		}
		let pending = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		await withTaskGroup(of: Void.self) { group in
			group.addTask { #expect(await pending.peer(by: .name("missing")) == nil) }
			group.cancelAll()
		}
		#expect(await pending.pendingLookupCount == 0)
	}

	@Test("Runner cancellation joins the injected-clock sleep and ends activity observers")
	func cancellation() async throws {
		let clock = PeerManualClock()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(2)
		node.addresses = try [IPPrefixText("100.0.0.2/32")]
		node.allowedIps = nil
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		await runtime.updateDERPTransports([1: UnderlayTransportID(1)])
		_ = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(PeerRuntimeError) {
					try await runtime.run(unixTime: { .zero }, send: { _ in })
					Issue.record("Expected cancellation")
				} catch {
					if case .cancelled = error {} else { Issue.record("Unexpected \(error)") }
				}
			}
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(await runtime.peerCount == 0)
		#expect(await runtime.activePeers.isEmpty)
	}
}

extension NetmapSnapshot {
	static func runtimeSnapshot(
		_ nodes: [Control::Node],
		local: Control::Node? = nil
	) throws -> NetmapSnapshot {
		var snapshot = NetmapSnapshot()
		snapshot.node = try local ?? Control::Node.peerNode(100)
		snapshot.peers = Dictionary(uniqueKeysWithValues: nodes.map { ($0.id, $0) })
		return snapshot
	}
}
