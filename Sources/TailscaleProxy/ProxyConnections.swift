// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

/// Admission and shutdown cover sockets still queued by the NIO accept stream,
/// as well as active workers. The lock protects only this short synchronous list.
final class ProxyConnections: Sendable {
	struct State {
		var stopped = false
		var channels: [ObjectIdentifier: any Channel] = [:]
	}
	let state = Mutex(State())
	let maximum: Int

	init(maximum: Int) {
		self.maximum = maximum
	}

	func insert(_ channel: any Channel) -> Bool {
		let admitted = state.withLock { state in
			guard !state.stopped, state.channels.count < maximum else { return false }
			state.channels[ObjectIdentifier(channel)] = channel
			return true
		}
		if admitted {
			channel.closeFuture.whenComplete { _ in
				_ = self.state.withLock { $0.channels.removeValue(forKey: ObjectIdentifier(channel)) }
			}
		} else {
			channel.close(promise: nil)
		}
		return admitted
	}

	func stop() -> [any Channel] {
		let channels = state.withLock { state in
			state.stopped = true
			return Array(state.channels.values)
		}
		for channel in channels { channel.close(promise: nil) }
		return channels
	}
}
