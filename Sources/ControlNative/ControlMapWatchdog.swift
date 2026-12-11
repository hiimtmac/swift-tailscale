// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Synchronization

/// Ends a map long poll that delivers no complete message for `timeout`. Control
/// sends a keepalive about every minute, so silence means a half-open connection
/// (NAT expiry, sleep) that TCP alone would not report. As in Go, the deadline is
/// re-armed after each decoded message, keepalives included, and does not run
/// while a message is processed; bytes trickling into one message do not reset it.
/// Rust has no watchdog; reference difference CL2, described in <doc:ReconnectLifecycle>.
final class ControlMapWatchdog<C: Clock<Duration>>: Sendable {
	static var defaultTimeout: Duration { .seconds(120) }

	private let clock: C
	private let timeout: Duration
	/// Nil while a message is being processed.
	private let deadline: Mutex<C.Instant?>
	private let expired = Mutex(false)

	init(
		clock: C,
		timeout: Duration = defaultTimeout
	) {
		self.clock = clock
		self.timeout = timeout
		deadline = Mutex(clock.now.advanced(by: timeout))
	}

	func pause() {
		deadline.withLock { $0 = nil }
	}

	func rearm() {
		let next = clock.now.advanced(by: timeout)
		deadline.withLock { $0 = next }
	}

	/// Runs `poll` in the caller's task beside a watchdog child. On expiry the
	/// watchdog closes `attempt`, which fails the poll; that failure is reported
	/// as `.connection(.timedOut)`.
	func run(
		attempt: ControlConnectionAttempt,
		_ poll: () async throws -> Void
	) async throws(MapPollingError) {
		do {
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { await self.watch(attempt: attempt) }
				defer { group.cancelAll() }
				try await poll()
			}
		} catch {
			if expired.withLock({ $0 }) { throw .connection(.timedOut) }
			throw .wrapping(error)
		}
	}

	private func watch(attempt: ControlConnectionAttempt) async {
		while !Task.isCancelled {
			let wake = deadline.withLock { $0 } ?? clock.now.advanced(by: timeout)
			do { try await clock.sleep(until: wake, tolerance: nil) } catch { return }
			guard let current = deadline.withLock({ $0 }), current <= clock.now else { continue }
			expired.withLock { $0 = true }
			attempt.cancel()
			return
		}
	}
}
