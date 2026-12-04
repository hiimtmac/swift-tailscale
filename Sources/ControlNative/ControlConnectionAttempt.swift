// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Logging
import NIOCore
import Synchronization

/// Shared cancellation coordination across the caller, deadline and event loop.
/// Channel operations run outside the short critical section to avoid reentry.
final class ControlConnectionAttempt: Sendable {
	private struct State {
		var cancelled = false
		var channels: [any Channel] = []
	}
	private let state = Mutex(State())
	private let onCleanupError: @Sendable (any Error) -> Void

	init(
		logger: Logger = .current,
		onCleanupError: (@Sendable (any Error) -> Void)? = nil
	) {
		// Nothing else observes a cleanup failure, so it is logged at info.
		self.onCleanupError =
			onCleanupError ?? { error in
				logger.info("Control channel cleanup failed", metadata: ["error": "\(error)"])
			}
	}

	func register(_ channel: any Channel) throws(RegistrationError) {
		let cancelled = state.withLock { state in
			if state.cancelled { return true }
			state.channels.append(channel)
			return false
		}
		if cancelled {
			// DNS can produce candidates after its caller has cancelled. The close
			// operation retains its reporter even after the attempt's scope exits.
			close(channel)
			throw .cancelled
		}
	}

	func cancel() {
		let channels = state.withLock { state in
			guard !state.cancelled else { return [any Channel]() }
			state.cancelled = true
			return state.channels
		}
		for channel in channels {
			// Channel inactivity releases upgrade/HTTP readers. Injecting an error
			// first lets their handlers close with a nil promise, losing the actual
			// close result. The cancelled task still owns cancellation classification.
			close(channel)
		}
	}

	/// NIO's closeFuture always succeeds. Observe the close operation itself,
	/// before starting it, so cleanup errors reach the owner even on cancellation.
	@discardableResult
	func close(_ channel: any Channel) -> EventLoopFuture<Void> {
		let completion = channel.eventLoop.makePromise(of: Void.self)
		let report = onCleanupError
		completion.futureResult.whenFailure { error in
			guard error as? ChannelError != .alreadyClosed else { return }
			report(error)
		}
		channel.close(promise: completion)
		return completion.futureResult
	}

	/// Adapt NIO/codec errors to the existing typed Control boundary. A second
	/// close failure is reported separately and cannot replace the primary error.
	func withChannel<Value: Sendable>(
		_ channel: any Channel,
		operation: () async throws -> Value
	) async throws(RegistrationError) -> Value {
		let value: Value
		do {
			value = try await operation()
		} catch {
			let primary = RegistrationError.wrapping(error)
			do {
				try await close(channel).get()
			} catch {
				// close reports real failures; already-closed is ordinary cancellation
				// or teardown. Preserve the initiating operation's typed error.
			}
			await join(channel)
			throw primary
		}
		do {
			try await close(channel).get()
			await join(channel)
			return value
		} catch {
			let failure = RegistrationError.wrapping(error)
			await join(channel)
			// The peer or cancellation may have closed the channel after the
			// operation completed. Ordinary teardown must preserve its result.
			if error as? ChannelError == .alreadyClosed { return value }
			throw failure
		}
	}

	func join(_ channel: any Channel) async {
		do {
			try await channel.closeFuture.get()
		} catch {
			// NIO documents this future as never failing. Retain diagnostics if an
			// alternate Channel violates that contract; close errors use close().
			onCleanupError(error)
		}
	}
}
