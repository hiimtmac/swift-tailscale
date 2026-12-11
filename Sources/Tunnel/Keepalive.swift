// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import RuntimeSupport

/// Traffic-driven keepalive bookkeeping, owned by the peer's enclosing task.
/// No periodic keepalive is enabled for an idle session.
package struct Keepalive<C: Clock<Duration>>: Sendable {
	private let epoch: ClockEpoch<C>
	package private(set) var nextDeadline: Deadline?
	// A dispatched handle remains present in pinned Rust if the session expired.
	// Keep that pending state separate from the event's remaining wakeup range.
	private var pending = false
	private var sendAnother = false

	package init(clock: C) {
		self.init(epoch: ClockEpoch(clock: clock))
	}

	init(epoch: ClockEpoch<C>) {
		self.epoch = epoch
	}

	package var nextDispatchRange: TimeRange<C.Instant>? {
		// Not `map(epoch.range)`: that closure boxes the epoch on every call.
		if let nextDeadline { epoch.range(nextDeadline) } else { nil }
	}

	package var isDue: Bool {
		if let nextDeadline { epoch.now >= nextDeadline.start } else { false }
	}

	/// Pinned Rust counts every authenticated transport packet, including empty ones.
	package mutating func receivedTransport() {
		guard !pending else {
			sendAnother = true
			return
		}
		schedule()
	}

	// Sharing this path keeps clock reads off pending receives: an
	// already-pending receive reads no clock.
	private mutating func schedule() {
		pending = true
		let now = epoch.now
		// Around WireGuard's 10-second KeepaliveTimeout; the range lets wakeups coalesce.
		nextDeadline = Deadline(start: now + .seconds(9), end: now + .seconds(11))
	}

	/// Consume a due wakeup, retaining Rust's pending handle until a successful send.
	mutating func takeDue() -> Bool {
		guard isDue else { return false }
		nextDeadline = nil
		return true
	}

	package mutating func didSendKeepalive() {
		if sendAnother {
			schedule()
			sendAnother = false
		} else {
			nextDeadline = nil
			pending = false
		}
	}

	package mutating func cancel() {
		nextDeadline = nil
		pending = false
		sendAnother = false
	}
}
