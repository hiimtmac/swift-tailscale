// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A single cancellation right. Dropping it cancels; forgetting it leaves the event queued.
/// Weak ownership allows this handle to outlive both its event and its scheduler.
package struct ScheduledHandle<Event: Sendable, Instant: InstantProtocol>: ~Copyable, Sendable {
	private weak var storage: ScheduledStorage<Event, Instant>?
	private let id: UInt64
	private let start: Instant

	init(
		storage: ScheduledStorage<Event, Instant>,
		id: UInt64,
		start: Instant
	) {
		self.storage = storage
		self.id = id
		self.start = start
	}

	deinit {
		storage?.cancel(id, startingAt: start)
	}

	package consuming func cancel() {
		// Consuming self runs deinit at the end of this call.
	}

	package consuming func forget() {
		storage = nil
	}
}
