// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tailscale

@Suite("tailscale::Device public lifecycle behavioral coverage", .timeLimit(.minutes(1)))
struct NodeLifecycleTests {
	@Test("Interactive outcome is preserved for pending callers across immediate followup")
	func interactive() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			for _ in 0..<3 {
				group.addTask {
					let authorization = try await node.authorization()
					#expect(authorization == .interactiveRequired(url: "https://example.com/auth"))
				}
			}
			try await waitForRequests(3, node: node)
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.publishAuthorization(.interactiveRequired(url: "https://example.com/auth"))
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			for _ in 0..<3 { try await group.next() }
			#expect(try await node.authorization() == .authorized)
			await node.shutdown()
			try await group.waitForAll()
		}
		#expect(await node.pendingAuthorizationCount == 0)
		await #expect(throws: NodeError.stopped) { try await node.authorization() }
	}

	@Test("Rejected key remains the terminal outcome for pending and later queries")
	func rejectedKey() async throws {
		let node = try TailscaleNode(authKey: "synthetic-rejected-key")
		await withTaskGroup(of: Void.self) { group in
			for _ in 0..<3 {
				group.addTask {
					await #expect(throws: NodeError.authKeyRejected) { try await node.authorization() }
				}
			}
			while await node.pendingAuthorizationCount != 3 { await Task.yield() }
			await #expect(throws: NodeError.authKeyRejected) {
				try await node.run { _ throws(NodeError) in throw .authKeyRejected }
			}
		}
		await node.shutdown()
		await #expect(throws: NodeError.authKeyRejected) { try await node.authorization() }
		#expect(await node.pendingAuthorizationCount == 0)
	}

	@Test("Cancelling a query leaves the node available to other callers")
	func queryCancellation() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { queries in
			queries.addTask {
				await #expect(throws: NodeError.cancelled) { try await node.authorization() }
			}
			try await waitForRequests(1, node: node)
			queries.cancelAll()
		}
		#expect(await node.pendingAuthorizationCount == 0)
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			#expect(try await node.authorization() == .authorized)
			await node.shutdown()
		}
	}

	@Test("Duplicate run cannot change the active node; shutdown is idempotent")
	func duplicateRun() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			#expect(try await node.authorization() == .authorized)
			await #expect(throws: NodeError.alreadyStarted) {
				try await node.run { _ throws(NodeError) in Issue.record("Duplicate service started") }
			}
			#expect(try await node.authorization() == .authorized)
			group.addTask { await node.shutdown() }
			await node.shutdown()
		}
		await node.shutdown()
	}

	@Test("Shutdown before run resolves queries and prevents startup")
	func stopBeforeRun() async throws {
		let node = try TailscaleNode()
		await node.shutdown()
		await #expect(throws: NodeError.stopped) {
			try await node.run { _ throws(NodeError) in Issue.record("Stopped service started") }
		}
		await #expect(throws: NodeError.stopped) { try await node.authorization() }
	}

	@Test("Parent cancellation joins service cleanup and resolves pending queries")
	func cancellation() async throws {
		let node = try TailscaleNode()
		let cleaned = NodeCleanupObservation()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: NodeError.cancelled) {
					try await node.run { owner throws(NodeError) in
						await cleaned.started()
						await owner.waitForStopRequest()
						await cleaned.finished()
					}
				}
			}
			while await !(cleaned.isStarted) { await Task.yield() }
			group.cancelAll()
		}
		#expect(await cleaned.isFinished)
		await #expect(throws: NodeError.cancelled) { try await node.authorization() }
	}

	private func waitForRequests(
		_ count: Int,
		node: TailscaleNode
	) async throws {
		while await node.pendingAuthorizationCount != count {
			try Task.checkCancellation()
			await Task.yield()
		}
	}
}

private actor NodeCleanupObservation {
	var isStarted = false
	var isFinished = false

	func started() {
		isStarted = true
	}

	func finished() {
		isFinished = true
	}
}
