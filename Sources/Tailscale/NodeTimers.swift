// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The node's clock for timers outside its runtime: lookup and connection
/// deadlines, resolver start delays and answer expiry. Production uses
/// `ContinuousClock`; tests inject a manual clock.
struct NodeTimers: Sendable {
	/// Time elapsed since the timers were created.
	let now: @Sendable () -> Duration
	let sleep: @Sendable (Duration) async throws(CancellationError) -> Void

	init<C: Clock<Duration>>(clock: C) {
		let start = clock.now
		now = { start.duration(to: clock.now) }
		sleep = { duration throws(CancellationError) in
			do {
				try await clock.sleep(for: duration)
			} catch {
				// A clock fails a sleep only through cancellation.
				throw CancellationError()
			}
		}
	}

	static let continuous = NodeTimers(clock: ContinuousClock())

	/// `body`, or `timedOut` once `limit` elapses first; the loser is cancelled.
	func withTimeout<R: Sendable>(
		_ limit: Duration,
		_ body: @escaping @Sendable () async throws(NodeError) -> R
	) async throws(NodeError) -> R {
		let sleep = sleep
		let outcome = await withTaskGroup(of: Result<R, NodeError>?.self) { group in
			group.addTask {
				do throws(NodeError) {
					return try await .success(body())
				} catch {
					return .failure(error)
				}
			}
			group.addTask {
				do {
					try await sleep(limit)
					return .failure(.timedOut)
				} catch {
					return nil
				}
			}
			defer { group.cancelAll() }
			while let next = await group.next() {
				if let next { return next }
			}
			return .failure(.cancelled)
		}
		guard !Task.isCancelled else { throw .cancelled }
		return try outcome.get()
	}
}
