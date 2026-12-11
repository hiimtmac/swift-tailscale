// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tailscale

@Suite("Node packet callback cancellation", .timeLimit(.minutes(1)))
struct NodePacketCancellationTests {
	@Test("Cancelling a packet child leaves the owning node running")
	func cancelledSender() async throws(any Error) {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { services async throws(any Error) in
			defer { services.cancelAll() }
			services.addTask {
				try await node.run { owner throws(NodeError) in
					await withTaskGroup(of: Void.self) { senders in
						// Discovery replaces an in-flight send when its inputs change.
						// Cancellation belongs to that child, not to node.run().
						senders.cancelAll()
						senders.addTask {
							#expect(Task.isCancelled)
							await owner.packetFailed(.cancelled)
						}
					}
					#expect(!Task.isCancelled)
					#expect(await owner.phase == .running)
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			#expect(try await node.authorization() == .authorized)
			#expect(await node.lastNetworkIssue == nil)
			#expect(await node.state.failure == nil)
			await node.shutdown()
		}
		#expect(await node.state.failure == nil)
	}

	@Test(
		"Late packets tolerate the closed stack only during joined shutdown",
		arguments: [NodeError.stopped, .internalFailure, .serviceEnded(.forwarding)]
	)
	func shutdownPacket(failure: NodeError) async throws(any Error) {
		let node = try TailscaleNode()
		let cleanup = NodeShutdownGate()
		let closed = failure == .stopped
		try await withThrowingTaskGroup(of: Void.self) { services async throws(any Error) in
			defer { services.cancelAll() }
			services.addTask {
				do throws(NodeError) {
					try await node.runUntilShutdown(cleanup: cleanup)
					#expect(closed)
				} catch {
					#expect(!closed)
					#expect(error == failure)
				}
			}
			_ = try await node.authorization()
			services.addTask { await node.shutdown() }
			while await node.pendingShutdownCount != 1 { await Task.yield() }
			// A relay callback can reach the closed stack before cancellation
			// reaches that callback. Fix the ordering without a timing assumption.
			#expect(!Task.isCancelled)
			await node.packetFailed(failure, in: .forwarding)
			#expect(await node.state.failure == (closed ? nil : failure))
			await cleanup.open()
			try await services.waitForAll()
		}
		#expect(await node.state.failure == (closed ? nil : failure))
	}

	@Test(
		"Unrequested cancellation and real failures still terminate the node",
		arguments: [
			(false, NodeError.cancelled), (false, .internalFailure), (true, .internalFailure),
			(false, .stopped), (true, .stopped),
			(false, .serviceEnded(.forwarding)), (true, .serviceEnded(.forwarding)),
		]
	)
	func genuineFailure(
		cancelled: Bool,
		failure: NodeError
	) async throws(any Error) {
		let node = try TailscaleNode()
		await #expect(throws: failure) {
			try await node.run { owner throws(NodeError) in
				await withTaskGroup(of: Void.self) { senders in
					if cancelled { senders.cancelAll() }
					senders.addTask { await owner.packetFailed(failure, in: .forwarding) }
				}
				await owner.waitForStopRequest()
			}
		}
		#expect(await node.state.failure == failure)
	}
}
