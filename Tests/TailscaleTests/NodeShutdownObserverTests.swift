// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tailscale

@Suite("Shutdown finishes node observations", .timeLimit(.minutes(1)))
struct NodeShutdownObserverTests {
	@Test("Pending peer and state observers finish independently")
	func observers() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			try await withThrowingTaskGroup(of: Void.self) { work async throws(any Error) in
				work.addTask { () async throws(any Error) in
					var iterator = await node.peerUpdates().makeAsyncIterator()
					#expect(try await iterator.next() != nil)
					#expect(try await iterator.next() == nil)
					#expect(try await iterator.next() == nil)
				}
				work.addTask { () async throws(any Error) in
					var iterator = await node.stateUpdates().makeAsyncIterator()
					var last = try await iterator.next()
					while let state = try await iterator.next() { last = state }
					#expect(last?.phase == .stopped)
					#expect(last?.failure == nil)
					#expect(try await iterator.next() == nil)
				}
				while true {
					let peers = await node.pendingPeerUpdateCount
					let states = await node.stateWaiters.count
					if peers == 1, states == 1 { break }
					await Task.yield()
				}
				await node.shutdown()
				try await work.waitForAll()
			}
			#expect(await node.pendingPeerUpdateCount == 0)
			#expect(await node.stateWaiters.isEmpty)
		}
	}

	@Test("Shutdown resolves queries waiting for their first network map")
	func query() async throws {
		let node = try TailscaleNode()
		let cleanup = NodeShutdownGate()
		await cleanup.open()
		try await withThrowingTaskGroup(of: Void.self) { work async throws(any Error) in
			work.addTask { () async throws(any Error) in try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			work.addTask { () async throws(any Error) in
				await #expect(throws: NodeError.stopped) { try await node.selfNode() }
			}
			while await node.pendingMapCount != 1 { await Task.yield() }
			await node.shutdown()
			try await work.waitForAll()
		}
		#expect(await node.pendingMapCount == 0)
	}
}
