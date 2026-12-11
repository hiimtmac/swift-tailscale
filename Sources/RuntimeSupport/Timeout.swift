// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Task groups transport the two completion paths as values so the outer API can
// retain typed throws despite Clock.sleep and task-group error erasure.
private enum TimeoutOutcome<Value: Sendable, Failure: Error>: Sendable {
	case value(Value)
	case failure(TimeoutError<Failure>)
}

extension Clock where Duration == Swift::Duration {
	/// Race work against an injected clock's deadline, cancelling and joining the loser.
	/// Cancellation is cooperative: an operation that ignores it can delay this function's return.
	/// If both children finish together, either result may win. An already-expired deadline
	/// does not start the operation. Parent cancellation takes precedence before returning.
	package func withDeadline<Value: Sendable, Failure: Error>(
		_ deadline: Instant,
		operation: @Sendable @escaping () async throws(Failure) -> Value
	) async throws(TimeoutError<Failure>) -> Value {
		guard !Task.isCancelled else { throw .cancelled }
		guard now < deadline else { throw .expired }
		let outcome = await withTaskGroup(of: TimeoutOutcome<Value, Failure>.self) { group in
			group.addTask {
				do throws(Failure) { return try await .value(operation()) } catch {
					return .failure(.operation(error))
				}
			}
			group.addTask {
				do {
					try await self.sleep(until: deadline, tolerance: .zero)
					return .failure(.expired)
				} catch is CancellationError {
					return .failure(.cancelled)
				} catch {
					return .failure(.clock(error))
				}
			}
			defer { group.cancelAll() }
			// Exactly two children were added; neither is discarded by cancellation.
			return await group.next()!
		}
		guard !Task.isCancelled else { throw .cancelled }
		switch outcome {
		case .value(let value): return value
		case .failure(let error): throw error
		}
	}

	package func withTimeout<Value: Sendable, Failure: Error>(
		for duration: Duration,
		operation: @Sendable @escaping () async throws(Failure) -> Value
	) async throws(TimeoutError<Failure>) -> Value {
		try await withDeadline(now.advanced(by: duration), operation: operation)
	}
}
