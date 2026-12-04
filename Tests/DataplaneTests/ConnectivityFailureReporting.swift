// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Report a nested child failure to the outer supervisor even while its parent
/// owns a non-Sendable DERP receiver and cannot concurrently drain group.next().
extension ThrowingTaskGroup where ChildTaskResult == Void, Failure == any Error {
	mutating func addReportingTask(
		to failures: AsyncStream<any Error>.Continuation,
		operation: @Sendable @escaping () async throws -> Void
	) {
		addTask {
			do {
				try await operation()
			} catch {
				if !Task.isCancelled { failures.yield(error) }
				throw error
			}
		}
	}
}
