// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Control
@testable import Dataplane

@Suite("Peer path reset delivery", .timeLimit(.minutes(1)))
struct PeerPathObserverTests {
	@Test("A slow subscriber retains every affected address across more than 64 changes")
	func coalescing() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		let nodes = try (1...130).map { try Control::Node.peerNode($0) }
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot(nodes))
		let first = try #require(await runtime.peerID(.controlID(1)))
		_ = await runtime.withPeerWork(first) { token in
			#expect(
				await runtime.selectUnderlay(
					.init(transport: UnderlayTransportID(9), endpoint: nodes[0].key),
					for: token
				)
			)
		}
		let seen = AsyncStream<[IPAddress]>.makeStream()
		let permit = AsyncStream<Void>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await runtime.observePathChanges { changes in
					seen.continuation.yield(Array(changes.keys))
					var iterator = permit.stream.makeAsyncIterator()
					_ = await iterator.next()
				}
				seen.continuation.finish()
			}
			var iterator = seen.stream.makeAsyncIterator()
			// Late subscriptions reset peers that already have a selected direct path.
			#expect(await Set(iterator.next() ?? []) == Set(nodes[0].addresses.map(\.ip.address)))
			for node in nodes {
				guard let id = await runtime.peerID(.controlID(node.id)) else {
					Issue.record("Missing peer")
					continue
				}
				_ = await runtime.withPeerWork(id) { token in
					#expect(
						await runtime.selectUnderlay(
							.init(transport: UnderlayTransportID(9), endpoint: node.key),
							for: token
						)
					)
					#expect(await runtime.selectUnderlay(nil, for: token))
				}
			}
			permit.continuation.yield()
			#expect(await Set(iterator.next() ?? []) == Set(nodes.flatMap { $0.addresses.map(\.ip.address) }))
			group.cancelAll()
		}
		#expect(await runtime.pathObservers.isEmpty)
	}

	@Test("Removal and address replacement reset the old addresses", arguments: [false, true])
	func invalidation(_ replacement: Bool) async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		let node = try Control::Node.peerNode(1)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.controlID(1)))
		_ = await runtime.withPeerWork(id) { token in
			#expect(
				await runtime.selectUnderlay(.init(transport: UnderlayTransportID(9), endpoint: node.key), for: token)
			)
		}
		var updated = node
		updated.addresses = try [IPPrefixText("100.64.99.1/32")]
		let snapshot = try NetmapSnapshot.runtimeSnapshot(replacement ? [updated] : [])
		let seen = AsyncStream<[IPAddress]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await runtime.observePathChanges { seen.continuation.yield(Array($0.keys)) }
				seen.continuation.finish()
			}
			var iterator = seen.stream.makeAsyncIterator()
			#expect(await Set(iterator.next() ?? []) == Set(node.addresses.map(\.ip.address)))
			await runtime.apply(snapshot)
			#expect(await Set(iterator.next() ?? []) == Set(node.addresses.map(\.ip.address)))
			group.cancelAll()
		}
		#expect(await runtime.pathObservers.isEmpty)
	}

	@Test("Activity expiry delivers the direct-to-relay reset")
	func inactivity() async throws {
		let fixture = try await DiscoveryFixture.make()
		let initial = await fixture.step()
		let ping = try #require(initial.packets.first { !$0.destination.endpoint.isRelay })
		try await fixture.reply(ping)
		await fixture.clock.advance(by: .seconds(5))
		_ = await fixture.step()
		let seen = AsyncStream<[IPAddress]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await fixture.runtime.observePathChanges { seen.continuation.yield(Array($0.keys)) }
				seen.continuation.finish()
			}
			var iterator = seen.stream.makeAsyncIterator()
			let direct = await iterator.next()
			#expect(direct?.isEmpty == false)
			await fixture.clock.advance(by: .seconds(40))
			await fixture.runtime.collectDiscoveryActivity()
			#expect(await Set(iterator.next() ?? []) == Set(direct ?? []))
			group.cancelAll()
		}
	}

	@Test("The current path is the trusted direct endpoint, else a connected home relay")
	func currentPath() async throws {
		let fixture = try await DiscoveryFixture.make()
		#expect(await fixture.runtime.currentPath(fixture.peer) == .relay(region: 1))
		let initial = await fixture.step()
		let ping = try #require(initial.packets.first { !$0.destination.endpoint.isRelay })
		guard case .udp(let endpoint) = ping.destination.endpoint else {
			Issue.record("Expected a UDP probe")
			return
		}
		try await fixture.reply(ping)
		// The relay stays current until selection publishes the direct path.
		#expect(await fixture.runtime.currentPath(fixture.peer) == .relay(region: 1))
		await fixture.clock.advance(by: .seconds(5))
		_ = await fixture.step()
		#expect(await fixture.runtime.currentPath(fixture.peer) == .direct(endpoint))
		await fixture.clock.advance(by: .seconds(40))
		await fixture.runtime.collectDiscoveryActivity()
		#expect(await fixture.runtime.currentPath(fixture.peer) == .relay(region: 1))
		await fixture.runtime.updateDERPTransports([:])
		#expect(await fixture.runtime.currentPath(fixture.peer) == nil)
	}

	@Test("Changes report whether each peer is now on a direct path")
	func direction() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		let node = try Control::Node.peerNode(1)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.controlID(1)))
		let route = UnderlayDestination(transport: UnderlayTransportID(9), endpoint: node.key)
		_ = await runtime.withPeerWork(id) { token in
			#expect(await runtime.selectUnderlay(route, for: token))
		}
		let addresses = node.addresses.map(\.ip.address)
		let seen = AsyncStream<[IPAddress: Bool]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await runtime.observePathChanges { seen.continuation.yield($0) }
				seen.continuation.finish()
			}
			var iterator = seen.stream.makeAsyncIterator()
			// A late subscription reports the existing direct path.
			#expect(await iterator.next() == Dictionary(uniqueKeysWithValues: addresses.map { ($0, true) }))
			_ = await runtime.withPeerWork(id) { token in
				#expect(await runtime.selectUnderlay(nil, for: token))
			}
			#expect(await iterator.next() == Dictionary(uniqueKeysWithValues: addresses.map { ($0, false) }))
			group.cancelAll()
		}
	}
}
