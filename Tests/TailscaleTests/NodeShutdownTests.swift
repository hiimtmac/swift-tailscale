// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tailscale

@Suite("Public node shutdown deadlines", .timeLimit(.minutes(1)))
struct NodeShutdownTests {
	@Test("Public timeout convenience joins the native-clock local runtime")
	func publicDeadline() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let completed = try await node.shutdown(timeout: .seconds(30))
			#expect(completed)
			#expect(await node.phase == .stopped)
		}
	}

	@Test("Completion before the deadline joins cleanup")
	func completion() async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		let cleanup = NodeShutdownGate()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask { () async throws(any Error) in try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			group.addTask { () async throws(any Error) in
				#expect(try await node.shutdown(timeout: .seconds(10), clock: clock))
				#expect(await node.phase == .stopped)
			}
			while await node.pendingShutdownCount != 1 { await Task.yield() }
			await clock.advance(by: .seconds(9))
			await cleanup.open()
			try await group.waitForAll()
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Expiry reports false only after held cleanup joins", arguments: [Duration.seconds(1), .seconds(2)])
	func expiry(advanceBy: Duration) async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		let cleanup = NodeShutdownGate()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask { () async throws(any Error) in try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			group.addTask { () async throws(any Error) in
				#expect(try await !node.shutdown(timeout: .seconds(1), clock: clock))
				#expect(await node.phase == .stopped)
				await cleanup.completed()
			}
			while await node.pendingShutdownCount != 1 { await Task.yield() }
			await clock.advance(by: advanceBy)
			while await cleanup.waitingCount == 0 { await Task.yield() }
			#expect(await node.phase == .stopping)
			#expect(await cleanup.completions == 0)
			await cleanup.open()
			try await group.waitForAll()
		}
		#expect(await cleanup.completions == 1)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Zero and negative budgets still stop and join an active node", arguments: [Duration.zero, .seconds(-1)])
	func expiredAtEntry(timeout: Duration) async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		let cleanup = NodeShutdownGate()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask { () async throws(any Error) in try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			group.addTask { () async throws(any Error) in
				#expect(try await !node.shutdown(timeout: timeout, clock: clock))
				#expect(await node.phase == .stopped)
				await cleanup.completed()
			}
			while await cleanup.waitingCount == 0 { await Task.yield() }
			#expect(await cleanup.completions == 0)
			#expect(await clock.pendingSleepCount == 0)
			await cleanup.open()
			try await group.waitForAll()
		}
	}

	@Test("Dormant and already stopped nodes need no deadline timer")
	func dormant() async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		#expect(try await node.shutdown(timeout: .zero, clock: clock))
		#expect(try await node.shutdown(timeout: .seconds(-1), clock: clock))
		#expect(await clock.pendingSleepCount == 0)
		#expect(await node.phase == .stopped)
		await withTaskGroup(of: Void.self) { callers in
			callers.cancelAll()
			callers.addTask {
				await #expect(throws: NodeError.cancelled) {
					try await node.shutdown(timeout: .zero, clock: clock)
				}
			}
		}
	}

	@Test("Concurrent callers share cleanup but keep independent deadlines")
	func concurrent() async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		let cleanup = NodeShutdownGate()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask { () async throws(any Error) in try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			let revision = await node.stateRevision
			group.addTask { () async throws(any Error) in
				#expect(try await !node.shutdown(timeout: .seconds(1), clock: clock))
			}
			group.addTask { () async throws(any Error) in
				#expect(try await node.shutdown(timeout: .seconds(10), clock: clock))
			}
			while await node.pendingShutdownCount != 2 { await Task.yield() }
			#expect(await node.stateRevision == revision + 1)
			await clock.advance(by: .seconds(1))
			await cleanup.open()
			try await group.waitForAll()
		}
		#expect(await clock.pendingSleepCount == 0)
		await node.shutdown()
		#expect(try await node.shutdown(timeout: .zero, clock: clock))
	}

	@Test("Cancelled deadline callers report cancellation after joining", arguments: [false, true])
	func cancellation(alreadyCancelled: Bool) async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		let cleanup = NodeShutdownGate()
		try await withThrowingTaskGroup(of: Void.self) { service async throws(any Error) in
			service.addTask { try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			await withTaskGroup(of: Void.self) { callers in
				if alreadyCancelled { callers.cancelAll() }
				callers.addTask {
					await #expect(throws: NodeError.cancelled) {
						try await node.shutdown(timeout: .seconds(10), clock: clock)
					}
					#expect(Task.isCancelled)
					#expect(await node.phase == .stopped)
					await cleanup.completed()
				}
				if !alreadyCancelled {
					while await node.pendingShutdownCount != 1 { await Task.yield() }
					callers.cancelAll()
				}
				while await cleanup.waitingCount == 0 { await Task.yield() }
				#expect(await cleanup.completions == 0)
				await cleanup.open()
			}
			try await service.waitForAll()
		}
		#expect(await clock.pendingSleepCount == 0)
	}
}

extension TailscaleNode {
	func runUntilShutdown(cleanup: NodeShutdownGate) async throws(NodeError) {
		try await run { owner throws(NodeError) in
			await owner.publishAuthorization(.authorized)
			await owner.waitForStopRequest()
			await cleanup.wait()
		}
	}
}
