// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

/// The channels of one DERP map fetch, closed when its deadline passes or its
/// caller is cancelled. NIO futures ignore task cancellation, so closing the
/// channel is what ends a connect, proxy handshake, TLS handshake or response
/// read that would otherwise keep the fetch's task group waiting.
/// Never call NIO while holding the lock: close may reenter handlers.
final class HTTPGetAttempt: Sendable {
	struct Cancelled: Error {}

	private struct State {
		var cancelled = false
		var channels: [any Channel] = []
	}
	private let state = Mutex(State())

	/// Called from each channel initializer, so a candidate that connects
	/// after cancellation is closed at once.
	func register(_ channel: any Channel) throws(Cancelled) {
		let cancelled = state.withLock { state in
			if state.cancelled { return true }
			state.channels.append(channel)
			return false
		}
		if cancelled {
			channel.close(promise: nil)
			throw Cancelled()
		}
	}

	func cancel() {
		let channels = state.withLock { state in
			guard !state.cancelled else { return [any Channel]() }
			state.cancelled = true
			return state.channels
		}
		for channel in channels {
			// Bypass TLS close-notify waiting when abandoning an incomplete fetch.
			channel.pipeline.fireErrorCaught(Cancelled())
			channel.close(promise: nil)
		}
	}
}
