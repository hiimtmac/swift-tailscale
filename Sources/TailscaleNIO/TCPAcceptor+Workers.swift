// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Tailscale

extension TCPAcceptor {
	/// Runs `workers` accept loops that each serve one connection at a time, so
	/// at most `workers` connections are active. Connection failures go to
	/// `onConnectionFailure` unless the loop is cancelled, and the loop keeps
	/// accepting. Cleanup failures are always reported, then propagate. Accept
	/// failures propagate unless they are the cancellation of a cancelled loop.
	/// `onStarted` runs once every worker is running. The first worker failure
	/// propagates immediately; scope exit cancels and joins the other workers.
	///
	/// One client's failed handshake or reset therefore ends only its own
	/// connection, which a hand-written `while` loop around
	/// `withConnection(body:)` easily gets wrong.
	public func serveConnections(
		workers: Int,
		onStarted: () async -> Void = {},
		onConnectionFailure: @escaping @Sendable (ChannelBridgeFailure) -> Void,
		onCleanupFailure: @escaping @Sendable (ChannelBridgeFailure, NodeError) -> Void,
		connection: @escaping @Sendable (borrowing TCPStream) async throws(ChannelBridgeFailure) -> Void
	) async throws(any Error) {
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			for _ in 0..<workers {
				group.addTask {
					while !Task.isCancelled {
						do throws(SocketScopeError<ChannelBridgeFailure>) {
							try await withConnection(body: connection)
						} catch {
							switch error {
							case .operation(let failure):
								if Task.isCancelled, failure == .cancelled { return }
								throw failure
							case .body(let failure):
								if !Task.isCancelled {
									onConnectionFailure(failure)
								}
							case .bodyAndCleanup(let failure, let cleanup):
								onCleanupFailure(failure, cleanup)
								throw error
							}
						}
					}
				}
			}
			await onStarted()
			// Observe the first failure immediately; waitForAll would wait on
			// sibling accepts before propagating it. Scope exit joins cancellation.
			while let _ = try await group.next() {}
		}
	}
}
