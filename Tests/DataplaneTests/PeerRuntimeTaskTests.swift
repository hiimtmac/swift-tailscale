// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Control
@testable import Dataplane

@Suite("Peer runtime task lifetime")
struct PeerRuntimeTaskTests {
	@Test("Changed work inputs cancel children and invalidate results outside the cancelled task")
	func replacement() async throws {
		let clock = PeerManualClock()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		let node = try Control::Node.peerNode(1)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let id = try #require(await runtime.peerID(.controlID(1)))
		let ready = AsyncStream<PeerWorkToken>.makeStream()
		var updated = node
		updated.endpoints = try [SocketAddressText("192.0.2.1:1234")]
		let snapshot = try NetmapSnapshot.runtimeSnapshot([updated])
		let token = await withTaskGroup(of: Void.self, returning: PeerWorkToken?.self) { group in
			group.addTask {
				#expect(
					await !runtime.withPeerWork(id) { token in
						ready.continuation.yield(token)
						do { try await clock.sleep(for: .seconds(100)) } catch {}
					}
				)
			}
			var iterator = ready.stream.makeAsyncIterator()
			let token = await iterator.next()
			await runtime.apply(snapshot)
			return token
		}
		let stale = try #require(token)
		let route = UnderlayDestination(transport: UnderlayTransportID(9), endpoint: node.key)
		#expect(await !runtime.selectUnderlay(route, for: stale))
		#expect(await runtime.peerWorkCount == 0)
		#expect(await clock.pendingSleepCount == 0)
		let other = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		try await other.apply(NetmapSnapshot.runtimeSnapshot([node]))
		#expect(await !other.selectUnderlay(route, for: stale))
		// Metadata-only patches preserve current work and a selected path.
		updated.online = true
		let metadata = try NetmapSnapshot.runtimeSnapshot([updated])
		let completed = await runtime.withPeerWork(id) { token in
			#expect(await runtime.selectUnderlay(route, for: token))
			await runtime.apply(metadata)
			#expect(await runtime.selectUnderlay(route, for: token))
			#expect(await runtime.selectUnderlay(nil, for: token))
		}
		#expect(completed)
	}

	@Test("Path observers see relay/direct switches with the peer's addresses until shutdown")
	func pathObservers() async throws {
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
		let seen = AsyncStream<[IPAddress]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await runtime.observePathChanges { seen.continuation.yield(Array($0.keys)) }
				seen.continuation.finish()
			}
			var iterator = seen.stream.makeAsyncIterator()
			let addresses = Set(node.addresses.map(\.ip.address))
			#expect(await Set(iterator.next() ?? []) == addresses)
			let completed = await runtime.withPeerWork(id) { token in
				#expect(await runtime.selectUnderlay(route, for: token))
				#expect(await runtime.selectUnderlay(route, for: token))
				#expect(await runtime.selectUnderlay(nil, for: token))
			}
			#expect(completed)
			#expect(await Set(iterator.next() ?? []) == addresses)
			await runtime.shutdown()
			#expect(await iterator.next() == nil)
		}
		#expect(await runtime.pathObservers.isEmpty)
	}

	@Test("Work tokens do not retain a destroyed runtime or identify a later instance")
	func expiredOwner() async throws {
		let expired = PeerRuntimeTaskTests.expiredPeerWorkToken()
		#expect(expired.owner == nil)
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([Control::Node.peerNode(1)]))
		// The first peer/generation values match. Owner lifetime must still reject it.
		#expect(await runtime.peerID(.controlID(1)) == expired.peer)
		#expect(await !runtime.selectUnderlay(nil, for: expired))
	}

	@Test("Timer output wakes at injected time; removing the peer cancels pending retries")
	func timer() async throws {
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
		let sent = AsyncStream<Int>.makeStream()
		let empty = try NetmapSnapshot.runtimeSnapshot([])
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(PeerRuntimeError) {
					try await runtime.run(unixTime: { .zero }) { output in
						sent.continuation.yield(output.batches.count)
					}
				} catch {
					if case .cancelled = error {} else { Issue.record("Unexpected \(error)") }
				}
			}
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(6))
			var iterator = sent.stream.makeAsyncIterator()
			#expect(await iterator.next() == 1)
			await runtime.apply(empty)
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(await runtime.activePeers.isEmpty)
	}

	@Test("Scoped activity subscribers receive membership and release on cancellation")
	func activityObserver() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		var node = try Control::Node.peerNode(2)
		node.addresses = try [IPPrefixText("100.0.0.2/32")]
		node.allowedIps = nil
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		await runtime.updateDERPTransports([1: UnderlayTransportID(1)])
		let changes = AsyncStream<Set<PeerID>>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await runtime.observeActivity { stream in
					for await update in stream { changes.continuation.yield(update) }
				}
			}
			var iterator = changes.stream.makeAsyncIterator()
			#expect(await iterator.next() == [])
			_ = try? await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
			#expect(await iterator.next() == [PeerID(0)])
			await runtime.apply(try! NetmapSnapshot.runtimeSnapshot([]))
			#expect(await iterator.next() == [])
			group.cancelAll()
		}
		#expect(await runtime.observers.isEmpty)
	}
}

extension PeerRuntimeTaskTests {
	fileprivate static func expiredPeerWorkToken() -> PeerWorkToken {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		return PeerWorkToken(peer: PeerID(0), generation: 0, owner: runtime)
	}
}
