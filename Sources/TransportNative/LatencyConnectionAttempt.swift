// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

/// Shared cancellation coordination with NIO, including late DNS candidates.
/// The probe scope closes every socket; the lock never encloses NIO calls.
final class LatencyConnectionAttempt: Sendable {
	private struct State {
		var cancelled = false
		var channels: [any Channel] = []
	}
	private let state = Mutex(State())

	func register(_ channel: any Channel) throws(NetworkCheckError) {
		let cancelled = state.withLock {
			if $0.cancelled { return true }
			$0.channels.append(channel)
			return false
		}
		if cancelled { throw .cancelled }
	}

	/// Freeze registration after the TCP race and promptly close redundant successes.
	func closeExcept(_ winner: any Channel) {
		let losers = state.withLock {
			$0.cancelled = true
			let losers = $0.channels.filter { $0 !== winner }
			$0.channels.removeAll { $0 !== winner }
			return losers
		}
		for channel in losers { channel.close(promise: nil) }
	}

	func cancel() {
		let channels = state.withLock {
			$0.cancelled = true
			return $0.channels
		}
		for channel in channels {
			channel.pipeline.fireErrorCaught(NetworkCheckError.cancelled)
			channel.close(promise: nil)
		}
	}
}
