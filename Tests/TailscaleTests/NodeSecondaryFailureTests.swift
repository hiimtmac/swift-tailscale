// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tailscale

@Suite("Joined service failure reporting", .timeLimit(.minutes(1)))
struct NodeSecondaryFailureTests {
	@Test("A published failure is not duplicated by throwing it or its stop signal", arguments: [false, true])
	func alreadyReported(cancelled: Bool) async throws {
		let node = try TailscaleNode()
		await #expect(throws: NodeError.authKeyRejected) {
			try await node.run { owner throws(NodeError) in
				await owner.fail(.authKeyRejected)
				await owner.runService(.control) { () throws(NodeError) in
					throw cancelled ? .cancelled : .authKeyRejected
				}
			}
		}
	}

	@Test("A cancelled sibling's real failure is preserved alongside the initiating error")
	func secondaryFailure() async throws {
		let node = try TailscaleNode()
		let first = NodeError.udpIO("first socket failure")
		let second = NodeError.udpIO("second socket close failure")
		let expected = NodeError.cleanup(primary: first, failures: [second])
		await #expect(throws: expected) {
			try await node.run { owner throws(NodeError) in
				await owner.runService(.direct) { () throws(NodeError) in throw first }
				await withTaskGroup(of: Void.self) { children in
					children.cancelAll()
					children.addTask {
						await owner.runService(.direct) { () throws(NodeError) in throw second }
					}
				}
			}
		}
		#expect(await node.state.failure == expected)
		await #expect(throws: expected) { try await node.authorization() }
	}
}
