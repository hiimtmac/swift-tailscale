// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tailscale

@Suite("Socket scope error and cleanup ownership")
struct NodeScopeTests {
	@Test("Body and cleanup errors both reach the caller")
	func bothFailures() async {
		let observation = ScopeObservation()
		let socket = ScopeSocket(observation: observation, closeError: .invalidSocket)
		do throws(SocketScopeError<ScopeBodyError>) {
			try await socket.withScope { _ throws(ScopeBodyError) in throw .failed(42) }
			Issue.record("Scope discarded its failures")
		} catch {
			#expect(error == .bodyAndCleanup(body: .failed(42), cleanup: .invalidSocket))
		}
		#expect(await observation.closeCount == 1)
	}

	@Test("Cancellation reaches application work and still joins release")
	func cancellation() async {
		let observation = ScopeObservation()
		await withTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				let socket = ScopeSocket(observation: observation, closeError: nil)
				do throws(SocketScopeError<NodeError>) {
					try await socket.withScope { _ throws(NodeError) in
						#expect(Task.isCancelled)
						throw .cancelled
					}
					Issue.record("Scope discarded cancellation")
				} catch {
					#expect(error == .body(.cancelled))
				}
				#expect(Task.isCancelled)
			}
		}
		#expect(await observation.closeCount == 1)
		#expect(await observation.cancelledAtRelease)
	}
}

private enum ScopeBodyError: Error, Equatable {
	case failed(Int)
}

private struct ScopeSocket: NodeScopedSocket, ~Copyable {
	let observation: ScopeObservation
	let closeError: NodeError?

	consuming func close() async throws(NodeError) {
		await observation.release(cancelled: Task.isCancelled)
		if let closeError { throw closeError }
	}
}

private actor ScopeObservation {
	var closeCount = 0
	var cancelledAtRelease = false

	func release(cancelled: Bool) {
		closeCount += 1
		cancelledAtRelease = cancelled
	}
}
