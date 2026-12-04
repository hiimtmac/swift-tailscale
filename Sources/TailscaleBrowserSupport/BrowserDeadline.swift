// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@MainActor
@_spi(BrowserSupport)
public enum BrowserDeadline {
	public static func run<C: Clock<Duration>, Value: Sendable>(
		clock: C,
		duration: Duration,
		operation: @escaping @MainActor @Sendable () async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try Task.checkCancellation()
		return try await withThrowingTaskGroup(of: Value.self) { group in
			group.addTask { try await operation() }
			group.addTask {
				try await clock.sleep(for: duration); throw BrowserClientError.timedOut
			}
			defer { group.cancelAll() }
			guard let result = try await group.next() else { throw BrowserClientError.closed }
			return result
		}
	}
}

/// An inactivity deadline for streaming exchanges. Network progress extends it;
/// time the application spends in its own callbacks does not count.
@MainActor
@_spi(BrowserSupport)
public final class BrowserProgressDeadline {
	private let clock: BrowserClock
	private let timeout: Duration
	private var deadline: BrowserClock.Instant?
	/// Callbacks running now; upload and download can pause at once.
	private var pauses = 0
	private let changed = BrowserStateSignal()

	init(clock: BrowserClock, timeout: Duration) {
		self.clock = clock
		self.timeout = timeout
		deadline = clock.now.advanced(by: timeout)
	}

	/// Network activity happened; the next must arrive within the timeout.
	public func progress() {
		if deadline != nil { deadline = clock.now.advanced(by: timeout) }
	}

	/// Runs an application callback with the deadline paused.
	public func paused<Value>(
		_ body: @MainActor () async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		pauses += 1
		if pauses == 1 {
			deadline = nil
			changed.pulse()
		}
		defer {
			pauses -= 1
			// Only the last callback to finish restarts the deadline.
			if pauses == 0 {
				deadline = clock.now.advanced(by: timeout)
				changed.pulse()
			}
		}
		return try await body()
	}

	public func run<Value: Sendable>(
		_ operation: @escaping @MainActor @Sendable () async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try Task.checkCancellation()
		return try await withThrowingTaskGroup(of: Value?.self) { group in
			group.addTask { try await operation() }
			group.addTask {
				try await self.watch(); return nil
			}
			defer { group.cancelAll() }
			guard let result = try await group.next(), let value = result else { throw BrowserClientError.closed }
			return value
		}
	}

	/// Throws `timedOut` once the current deadline passes without progress.
	private func watch() async throws(any Error) {
		while true {
			try Task.checkCancellation()
			guard let deadline else {
				await changed.wait()
				continue
			}
			if clock.now >= deadline { throw BrowserClientError.timedOut }
			let expired = try await sleepOrChange(until: deadline)
			// A paused or extended deadline is re-read on the next round.
			if expired, self.deadline == deadline { throw BrowserClientError.timedOut }
		}
	}

	private func sleepOrChange(until deadline: BrowserClock.Instant) async throws(any Error) -> Bool {
		try await withThrowingTaskGroup(of: Bool.self) { group in
			group.addTask {
				try await self.sleep(until: deadline); return true
			}
			group.addTask {
				await self.changed.wait(); return false
			}
			defer { group.cancelAll() }
			return try await group.next() ?? false
		}
	}

	private func sleep(until deadline: BrowserClock.Instant) async throws(any Error) {
		try await clock.sleep(until: deadline, tolerance: .zero)
	}
}
