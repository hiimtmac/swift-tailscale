// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import NIOCore
import Synchronization

/// Shared cancellation coordination between a Swift task and NIO's event loop.
/// This reference has shared ownership during setup, not unique session ownership.
/// Never call NIO while holding the lock: close may synchronously reenter handlers.
final class ConnectionAttempt: Sendable {
	private struct State {
		var cancelled = false
		var channel: any Channel?
	}
	private let state = Mutex(State())

	func register(_ channel: any Channel) throws(ConnectionError) {
		let cancelled = state.withLock { state in
			if state.cancelled { return true }
			state.channel = channel
			return false
		}
		if cancelled { throw .cancelled }
	}

	func cancel() {
		let channel = state.withLock { state in
			state.cancelled = true
			return state.channel
		}
		// Bypass TLS close-notify waiting when abandoning an incomplete connection.
		channel?.pipeline.fireErrorCaught(ConnectionError.cancelled)
		channel?.close(promise: nil)
	}
}
