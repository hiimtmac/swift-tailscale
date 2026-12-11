// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import TunnelIO

@testable import Tailscale

@Suite("Public node failure propagation", .timeLimit(.minutes(1)))
struct NodeFailureTests {
	@Test("Nonthrowing callback failure reaches run and pending queries")
	func callbackFailure() async throws {
		let node = try TailscaleNode()
		let failure = NodeError.serviceFailed(.forwarding, "synthetic failure")
		await #expect(throws: failure) {
			try await node.run { owner throws(NodeError) in
				await owner.fail(failure)
				await owner.waitForStopRequest()
				throw .cancelled
			}
		}
		await #expect(throws: failure) { try await node.authorization() }
	}

	@Test(
		"Recoverable packet failures remain observable without stopping the node",
		arguments: [false, true]
	)
	func recovery(_ segmentationRejected: Bool) async throws {
		let failure = segmentationRejected ? NodeError.udp(.segmentationRejected) : .udpUnavailable
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.packetFailed(failure)
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			#expect(try await node.authorization() == .authorized)
			#expect(await node.lastNetworkIssue == failure)
			#expect(await node.phase == .running)
			await node.shutdown()
		}
	}

	@Test("Cleanup failure retains the initiating failure")
	func cleanupFailure() async throws {
		let node = try TailscaleNode()
		let cleanup = NodeError.udpIO("synthetic close failure")
		await #expect(throws: NodeError.cleanup(primary: .authKeyRejected, failures: [cleanup])) {
			try await node.run { owner throws(NodeError) in
				await owner.fail(.authKeyRejected)
				await owner.cleanupFailed([cleanup])
			}
		}
	}

	@Test("Unexpected service completion is a failure")
	func earlyReturn() async throws {
		let node = try TailscaleNode()
		await #expect(throws: NodeError.serviceEnded(.forwarding)) {
			try await node.run { _ throws(NodeError) in }
		}
	}
}
