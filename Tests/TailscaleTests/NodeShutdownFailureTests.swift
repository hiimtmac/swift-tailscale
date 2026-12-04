// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
@testable import DataplaneNative
import Testing

@testable import Tailscale

@Suite("Shutdown error ownership", .timeLimit(.minutes(1)))
struct NodeShutdownFailureTests {
	@Test(
		"Normal service completion after a stop request is expected; real failures still propagate",
		arguments: [false, true]
	)
	func completionDuringShutdown(failing: Bool) async throws {
		let node = try TailscaleNode()
		let cleanup = NodeShutdownGate()
		let failure = NodeError.serviceFailed(.discovery, "synthetic discovery failure")
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				do throws(NodeError) {
					try await node.runUntilShutdown(cleanup: cleanup)
					#expect(!failing)
				} catch {
					#expect(failing)
					#expect(error == failure)
				}
			}
			_ = try await node.authorization()
			group.addTask { await node.shutdown() }
			while await node.pendingShutdownCount != 1 { await Task.yield() }
			// Model a service returning after the stop request, before cancellation
			// reaches its task. The readiness predicate fixes that ordering.
			#expect(!Task.isCancelled)
			await node.runService(.discovery) { () async throws(NodeError) in
				if failing { throw failure }
			}
			#expect(await node.state.failure == (failing ? failure : nil))
			await cleanup.open()
			try await group.waitForAll()
		}
		#expect(await node.phase == .stopped)
		#expect(await node.state.failure == (failing ? failure : nil))
	}

	@Test("A service that meets the closed stack during requested shutdown does not fail the node")
	func stoppedDuringShutdown() async throws {
		let node = try TailscaleNode()
		let cleanup = NodeShutdownGate()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask { try await node.runUntilShutdown(cleanup: cleanup) }
			_ = try await node.authorization()
			group.addTask { await node.shutdown() }
			while await node.pendingShutdownCount != 1 { await Task.yield() }
			// A relay delivery reaches the closed stack after the stop request, before
			// cancellation reaches its task (the retained SSH relay teardown failure).
			#expect(!Task.isCancelled)
			await node.runService(.forwarding) { () async throws(NodeError) in throw .stopped }
			#expect(await node.state.failure == nil)
			await cleanup.open()
			try await group.waitForAll()
		}
		#expect(await node.phase == .stopped)
		#expect(await node.state.failure == nil)
	}

	@Test("A service that meets a closed stack while running remains a terminal failure")
	func stoppedWhileRunning() async throws {
		let node = try TailscaleNode()
		await #expect(throws: NodeError.stopped) {
			try await node.run { owner throws(NodeError) in
				await owner.runService(.forwarding) { () async throws(NodeError) in throw .stopped }
			}
		}
	}

	@Test("Normal service completion while running remains a terminal failure")
	func unexpectedCompletion() async throws {
		let node = try TailscaleNode()
		await #expect(throws: NodeError.serviceEnded(.discovery)) {
			try await node.run { owner throws(NodeError) in
				await owner.runService(.discovery) {}
			}
		}
	}

	@Test(
		"Shared peer stop is cancellation only for a cancelled service; real errors remain failures",
		arguments: [false, true],
		[false, true]
	)
	func peerStop(
		cancelled: Bool,
		stopped: Bool
	) async throws {
		let node = try TailscaleNode()
		let error = stopped ? PeerRuntimeError.stopped : .clock(NodeError.internalFailure)
		let expected = cancelled && stopped ? NodeError.cancelled : .service(error, in: .discovery)
		await #expect(throws: expected) {
			try await node.run { owner throws(NodeError) in
				await withTaskGroup(of: Void.self) { services in
					if cancelled { services.cancelAll() }
					services.addTask {
						await owner.runService(.discovery) { () async throws(PeerRuntimeError) in
							// The peer runner's defer stops its shared actor before
							// cancelled discovery necessarily resumes from its wait.
							throw error
						}
					}
				}
				throw .cancelled
			}
		}
		#expect(await node.state.failure == expected)
	}

	@Test("Explicit service failures remain observable even from cancelled children")
	func cancelledServiceFailure() async throws {
		let node = try TailscaleNode()
		let failure = NodeError.serviceEnded(.discovery)
		await #expect(throws: failure) {
			try await node.run { owner throws(NodeError) in
				await withTaskGroup(of: Void.self) { services in
					services.cancelAll()
					services.addTask {
						await owner.runService(.discovery) { () async throws(NodeError) in
							throw failure
						}
					}
				}
				throw .cancelled
			}
		}
	}

	@Test("Parent cancellation and cleanup failure both reach the run owner")
	func cancelledCleanup() async throws {
		let node = try TailscaleNode()
		let cleanup = NodeError.udpIO("synthetic close failure")
		let expected = NodeError.cleanup(primary: .cancelled, failures: [cleanup])
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				await #expect(throws: expected) {
					try await node.run { owner throws(NodeError) in
						await owner.publishAuthorization(.authorized)
						await owner.waitForStopRequest()
						await owner.cleanupFailed([cleanup])
					}
				}
			}
			_ = try await node.authorization()
			group.cancelAll()
		}
		#expect(await node.phase == .stopped)
		#expect(await node.state.failure == expected)
	}

	@Test("Cleanup reports cannot mask a directly thrown service failure")
	func directAndCleanup() async throws {
		let node = try TailscaleNode()
		let primary = NodeError.serviceFailed(.forwarding, "synthetic forwarding failure")
		let first = NodeError.udpIO("first close failure")
		let second = NodeError.udpIO("second close failure")
		let expected = NodeError.cleanup(primary: primary, failures: [first, second])
		await #expect(throws: expected) {
			try await node.run { owner throws(NodeError) in
				await owner.cleanupFailed([first])
				await owner.cleanupFailed([second])
				throw primary
			}
		}
		#expect(await node.state.failure == expected)
		await #expect(throws: expected) { try await node.authorization() }
	}

	@Test("Deadline completion leaves service and cleanup failures with the run owner")
	func runOwnsFailure() async throws {
		let node = try TailscaleNode()
		let expected = NodeError.cleanup(primary: nil, failures: [.udpIO("synthetic close failure")])
		await #expect(throws: expected) {
			try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
				group.addTask {
					try await node.run { owner throws(NodeError) in
						await owner.publishAuthorization(.authorized)
						await owner.waitForStopRequest()
						await owner.cleanupFailed([.udpIO("synthetic close failure")])
					}
				}
				_ = try await node.authorization()
				#expect(try await node.shutdown(timeout: .seconds(10), clock: NodeShutdownClock()))
				#expect(await node.state.failure == expected)
				// Scope exit alone joins children without forwarding their failures.
				try await group.waitForAll()
			}
		}
	}
}
