// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Netstack
import Testing

@testable import Control
@_spi(AdapterSupport) @testable import Tailscale

@Suite("tailscale::Device query behavioral coverage", .timeLimit(.minutes(1)))
struct NodeQueryTests {
	@Test("Queries wait for a netmap, then match exact names, IPs and longest routes")
	func lookups() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				let peer = try await node.peer(named: "peer2.example.ts.net...")
				#expect(peer?.id == 2)
			}
			while await node.pendingMapCount != 1 { await Task.yield() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			try await group.next()
			#expect(try await node.selfNode().id == 1)
			#expect(try await node.ipv4Address().description == "100.64.0.1")
			#expect(try await node.ipv6Address().description == "fd7a::1")
			#expect(try await node.peer(named: "peer2")?.id == 2)
			#expect(try await node.peer(named: "PEER2") == nil)
			#expect(try await node.peer(named: "peer2.wrong.ts.net") == nil)
			#expect(try await node.peer(tailnetIP: IPAddress("100.64.0.2"))?.id == 2)
			#expect(try await node.peer(tailnetIP: IPAddress("10.1.2.3")) == nil)
			let routes = try await node.peers(routingTo: IPAddress("10.1.2.3"))
			#expect(Set(routes.map(\.id)) == [2, 3])
			#expect(try await node.peers(routingTo: IPAddress("10.1.3.4")).map(\.id) == [4])
			let retained = try await node.peer(named: "peer2")
			var removed = snapshot
			removed.peers = [:]
			await node.receive(removed, stack: UserspaceStack())
			#expect(try await node.peer(named: "peer2") == nil)
			#expect(retained?.hostname == "peer2")
			await node.shutdown()
		}
	}

	@Test("Every observer receives snapshots; cancelling one leaves others active")
	func observers() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		var first = await node.peerUpdates().makeAsyncIterator()
		var second = await node.peerUpdates().makeAsyncIterator()
		#expect(try await first.next() == [])
		#expect(try await second.next() == [])
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			#expect(try await first.next()?.map(\.id) == [2, 3, 4])
			#expect(try await second.next()?.map(\.id) == [2, 3, 4])
			let updates = await node.peerUpdates()
			await withTaskGroup(of: Void.self) { cancelled in
				cancelled.addTask {
					var iterator = updates.makeAsyncIterator()
					do {
						_ = try await iterator.next()
					} catch {
						Issue.record(error)
					}
					await #expect(throws: NodeError.cancelled) { try await iterator.next() }
				}
				while await node.pendingPeerUpdateCount != 1 { await Task.yield() }
				cancelled.cancelAll()
			}
			#expect(await node.pendingPeerUpdateCount == 0)
			var removed = snapshot
			removed.peers = [:]
			await node.receive(removed, stack: UserspaceStack())
			#expect(try await first.next() == [])
			await node.shutdown()
			#expect(try await first.next() == nil)
		}
	}

	@Test("State sequences expose final shutdown and then finish")
	func states() async throws {
		let node = try TailscaleNode()
		var states = await node.stateUpdates().makeAsyncIterator()
		#expect(try await states.next()?.phase == .idle)
		await node.shutdown()
		#expect(try await states.next()?.phase == .stopped)
		#expect(try await states.next() == nil)
	}

	@Test("A1: a runtime restart closes sockets with restarted and counts the restart; a stop still reports stopped")
	func restartClosesSockets() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		let first = UserspaceStack()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: first)
					await owner.waitForStopRequest()
				}
			}
			group.addTask {
				do throws(NetstackError) {
					try await first.run(clock: ContinuousClock())
				} catch {
					// The test closes this stack; any other end is a failure.
					#expect(error == .closed)
				}
			}
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4000)
			var states = await node.stateUpdates().makeAsyncIterator()
			#expect(try await states.next()?.restartCount == 0)
			do throws(SocketScopeError<NodeError>) {
				try await node.withUDPSocket(at: local) { socket throws(NodeError) in
					await node.beginRestart()
					await first.close()
					_ = try await socket.receive()
				}
				Issue.record("A socket on the closed stack kept receiving")
			} catch {
				switch error {
				case .body(let failure), .bodyAndCleanup(body: let failure, cleanup: _):
					#expect(failure == .restarted)
				case .operation(let failure):
					Issue.record("Unexpected operation failure \(failure)")
				}
			}
			let restarted = try await states.next()
			#expect(restarted?.restartCount == 1 && restarted?.phase == .running)
			// A socket on the replacement stack, then a real stop, reports stopped.
			let second = UserspaceStack()
			group.addTask {
				do throws(NetstackError) {
					try await second.run(clock: ContinuousClock())
				} catch {
					// The test closes this stack; any other end is a failure.
					#expect(error == .closed)
				}
			}
			await node.endRestart()
			await node.receive(snapshot, stack: second)
			do throws(SocketScopeError<NodeError>) {
				try await node.withUDPSocket(at: local) { socket throws(NodeError) in
					await second.close()
					_ = try await socket.receive()
				}
			} catch {
				switch error {
				case .body(let failure), .bodyAndCleanup(body: let failure, cleanup: _):
					#expect(failure == .stopped)
				case .operation(let failure):
					Issue.record("Unexpected operation failure \(failure)")
				}
			}
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	@Test("A listener across restarts opens again on the restarted services, then ends with its body")
	func listenerAcrossRestarts() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		let first = UserspaceStack()
		let second = UserspaceStack()
		let bodies = BodyCount()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: first)
					await owner.waitForStopRequest()
				}
			}
			for stack in [first, second] {
				group.addTask {
					do throws(NetstackError) {
						try await stack.run(clock: ContinuousClock())
					} catch {
						#expect(error == .closed)
					}
				}
			}
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4001)
			group.addTask {
				// The replacement runtime's first map, once the reopened listener waits for it.
				while await bodies.value < 1 { await Task.yield() }
				while await node.pendingMapCount == 0 { await Task.yield() }
				await node.endRestart()
				await node.receive(snapshot, stack: second)
			}
			try await node.withTCPListenerAcrossRestarts(at: local) { listener throws(NodeError) in
				guard await bodies.increment() == 1 else { return }
				await node.beginRestart()
				await first.close()
				do throws(SocketScopeError<Never>) {
					try await listener.acceptor.withConnection { _ in }
				} catch {
					guard case .operation(let failure) = error else { return }
					#expect(failure == .restarted)
					throw failure
				}
			}
			#expect(await bodies.value == 2)
			await node.shutdown()
			await second.close()
			try await group.waitForAll()
		}
	}

	@Test("A listener on the node's own address follows it when a new login changes it")
	func listenerFollowsAddress() async throws {
		let node = try TailscaleNode()
		var changed = try NetmapSnapshot.nodeTestFixture()
		changed.node!.addresses = try [IPPrefixText("100.64.0.1/32")]
		let snapshot = changed
		changed.node!.addresses = try [IPPrefixText("100.64.0.77/32")]
		let replacement = changed
		let first = UserspaceStack()
		let second = UserspaceStack()
		let bodies = BodyCount()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: first)
					await owner.waitForStopRequest()
				}
			}
			for stack in [first, second] {
				group.addTask {
					do throws(NetstackError) {
						try await stack.run(clock: ContinuousClock())
					} catch {
						#expect(error == .closed)
					}
				}
			}
			let original = try await node.ipv4Address()
			group.addTask {
				// The replacement runtime's first map, once the reopened listener waits for it.
				while await bodies.value < 1 { await Task.yield() }
				while await node.pendingMapCount == 0 { await Task.yield() }
				await node.endRestart()
				await node.receive(replacement, stack: second)
			}
			try await node.withTCPListenersAcrossRestarts(port: 4001) { listener throws(NodeError) in
				guard await bodies.increment() == 1 else {
					#expect(listener.localEndpoint.address.description == "100.64.0.77")
					#expect(listener.localEndpoint.port == 4001)
					return
				}
				#expect(listener.localEndpoint.address == original)
				await node.beginRestart()
				await first.close()
				do throws(SocketScopeError<Never>) {
					try await listener.acceptor.withConnection { _ in }
				} catch {
					guard case .operation(let failure) = error else { return }
					#expect(failure == .restarted)
					throw failure
				}
			}
			#expect(await bodies.value == 2)
			await node.shutdown()
			await second.close()
			try await group.waitForAll()
		}
	}

	@Test("Addresses read before a restart are never listened on in the replacement stack")
	func listenerNetworkAcrossRestart() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		var changed = snapshot
		changed.node!.addresses = try [IPPrefixText("100.64.0.77/32")]
		let replacement = changed
		let first = UserspaceStack()
		let second = UserspaceStack()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: first)
					await owner.waitForStopRequest()
				}
			}
			for stack in [first, second] {
				group.addTask {
					do throws(NetstackError) {
						try await stack.run(clock: ContinuousClock())
					} catch {
						#expect(error == .closed)
					}
				}
			}
			let network = try await node.listenerNetwork()
			#expect(network.addresses.count == 2)
			await node.beginRestart()
			await first.close()
			await node.endRestart()
			await node.receive(replacement, stack: second)
			do throws(SocketScopeError<Never>) {
				try await node.withTCPListeners(port: 4004, on: network) { listener in
					Issue.record("Listened on \(listener.localEndpoint.address)")
				}
				Issue.record("The replaced runtime still listens")
			} catch {
				guard case .operation(.restarted) = error else {
					Issue.record(error)
					return
				}
			}
			#expect(try await node.listenerNetwork().addresses.map(\.description) == ["100.64.0.77"])
			await node.shutdown()
			await second.close()
			try await group.waitForAll()
		}
	}

	@Test("One address's failed listener ends the others and its error propagates")
	func oneListenerFails() async throws {
		struct BodyFailure: Error, Equatable {}
		try await TailscaleNode.withLocalTestRuntime { node async throws in
			let accepting = BodyCount()
			do throws(SocketScopeError<any Error>) {
				try await node.withTCPListenersAcrossRestarts(port: 4003) { listener throws(any Error) in
					guard !listener.localEndpoint.address.isIPv4 else {
						_ = await accepting.increment()
						// Waits until the other listener's failure cancels it.
						try await listener.acceptor.withConnection { _ in }
						return
					}
					while await accepting.value == 0 { await Task.yield() }
					throw BodyFailure()
				}
				Issue.record("The listener's error was swallowed")
			} catch {
				guard case .body(let failure) = error else {
					Issue.record(error)
					return
				}
				#expect(failure is BodyFailure)
			}
			#expect(await accepting.value == 1)
		}
	}

	@Test("An unrelated listener body error during a restart propagates instead of reopening")
	func listenerErrorDuringRestart() async throws {
		struct BodyFailure: Error, Equatable {}
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		let first = UserspaceStack()
		let second = UserspaceStack()
		let bodies = BodyCount()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: first)
					await owner.waitForStopRequest()
				}
			}
			for stack in [first, second] {
				group.addTask {
					do throws(NetstackError) {
						try await stack.run(clock: ContinuousClock())
					} catch {
						#expect(error == .closed)
					}
				}
			}
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4002)
			group.addTask {
				// The replacement map arrives independently of the listener.
				while await bodies.value < 1 { await Task.yield() }
				await node.endRestart()
				await node.receive(snapshot, stack: second)
			}
			do throws(SocketScopeError<BodyFailure>) {
				try await node.withTCPListenerAcrossRestarts(at: local) { _ throws(BodyFailure) in
					_ = await bodies.increment()
					await node.beginRestart()
					throw BodyFailure()
				}
				Issue.record("The body's error was swallowed")
			} catch {
				#expect(error == .body(BodyFailure()))
			}
			#expect(await bodies.value == 1)
			await node.shutdown()
			await first.close()
			await second.close()
			try await group.waitForAll()
		}
	}

	@Test("The current tailnet follows control's domain, this node's name and MagicDNS through map updates")
	func currentTailnet() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.nodeTestFixture()
		var peers = await node.peerUpdates().makeAsyncIterator()
		#expect(try await peers.next() == [])
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			_ = try await peers.next()
			#expect(
				try await node.currentTailnet()
					== TailnetInfo(name: nil, magicDNSSuffix: "example.ts.net", magicDNSEnabled: false)
			)
			// A map that changes only this node and the tailnet still yields peers.
			var renamed = snapshot
			renamed.domain = "user@example.com"
			renamed.node?.name = "peer1.tail1234.ts.net."
			var dns = DNSConfig()
			dns.magicDNS = true
			renamed.dnsConfig = dns
			await node.receive(renamed, stack: UserspaceStack())
			#expect(try await peers.next()?.map(\.id) == [2, 3, 4])
			#expect(
				try await node.currentTailnet()
					== TailnetInfo(name: "user@example.com", magicDNSSuffix: "tail1234.ts.net", magicDNSEnabled: true)
			)
			let peer = try #require(try await node.peer(named: "peer2"))
			await #expect(throws: NodeError.nameNotFound) { try await node.currentPath(to: node.selfNode()) }
			var removed = renamed
			removed.peers = [:]
			await node.receive(removed, stack: UserspaceStack())
			await #expect(throws: NodeError.nameNotFound) { try await node.currentPath(to: peer) }
			await node.shutdown()
			try await group.waitForAll()
		}
		await #expect(throws: NodeError.stopped) { try await node.currentTailnet() }
	}

	@Test("A family the tailnet did not assign is unaddressable, not a malformed control response")
	func missingFamily() async throws {
		let node = try TailscaleNode()
		var ipv4Only = try NetmapSnapshot.nodeTestFixture()
		ipv4Only.node?.addresses = try [IPPrefixText("100.64.0.1/32")]
		let snapshot = ipv4Only
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			#expect(try await node.ipv4Address().description == "100.64.0.1")
			await #expect(throws: NodeError.unaddressable) { try await node.ipv6Address() }
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	@Test("Pre-map queries and peer observers receive terminal authorization rejection")
	func rejectedWaiters() async throws {
		let node = try TailscaleNode()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: NodeError.authKeyRejected) { try await node.selfNode() }
			}
			while await node.pendingMapCount != 1 { await Task.yield() }
			await #expect(throws: NodeError.authKeyRejected) {
				try await node.run { _ throws(NodeError) in throw .authKeyRejected }
			}
		}
		var peers = await node.peerUpdates().makeAsyncIterator()
		await #expect(throws: NodeError.authKeyRejected) { try await peers.next() }
	}
}

extension NetmapSnapshot {
	static func nodeTestFixture() throws -> NetmapSnapshot {
		var snapshot = NetmapSnapshot()
		for index in 1...4 {
			var node = Control::Node()
			node.id = Int64(index)
			node.stableId = "stable-\(index)"
			node.name = "peer\(index).example.ts.net."
			node.key = NodePublicKey(bytes: .init(repeating: UInt8(index)))
			node.discoKey = DiscoPublicKey(bytes: .init(repeating: UInt8(index)))
			node.addresses = try [IPPrefixText("100.64.0.\(index)/32"), IPPrefixText("fd7a::\(index)/128")]
			node.allowedIps = try node.addresses + [IPPrefixText(index == 4 ? "10.1.0.0/16" : "10.1.2.0/24")]
			if index == 1 { snapshot.node = node } else { snapshot.peers[node.id] = node }
		}
		return snapshot
	}
}

private actor BodyCount {
	private(set) var value = 0

	func increment() -> Int {
		value += 1
		return value
	}
}
