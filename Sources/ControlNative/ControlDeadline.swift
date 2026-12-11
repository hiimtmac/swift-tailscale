// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
enum ControlDeadline {
	/// Runs `operation` until `deadline`, closing `attempt` when the deadline
	/// passes. `closesOnCancellation: false` leaves a shared connection open when
	/// only the caller is cancelled; the operation must then end its own stream.
	static func run<C: Clock<Duration>, Value: Sendable>(
		clock: C,
		deadline: C.Instant,
		attempt: ControlConnectionAttempt,
		closesOnCancellation: Bool = true,
		operation: @escaping @Sendable () async throws -> Value
	) async throws(RegistrationError) -> Value {
		do {
			return try await withThrowingTaskGroup(of: Value.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try await withTaskCancellationHandler {
						try Task.checkCancellation()
						let value = try await operation()
						try Task.checkCancellation()
						return value
					} onCancel: {
						if closesOnCancellation { attempt.cancel() }
					}
				}
				group.addTask {
					try await clock.sleep(until: deadline, tolerance: .zero)
					attempt.cancel()
					throw RegistrationError.timedOut
				}
				return try await group.next()!
			}
		} catch {
			throw .wrapping(error)
		}
	}
}
