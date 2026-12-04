// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior: wireguard-go device/timers.go newHandshake (reference difference W9).
import RuntimeSupport

/// Starts a fresh handshake when sent data gets no authenticated reply, as
/// wireguard-go's `KeepaliveTimeout + RekeyTimeout` timer does. Rust's tunnel has
/// no such timer, so a session the peer forgot (for example after it restarted)
/// stalled until the 120-second rekey.
///
/// `package` because `Peer` stores it: other modules that copy or destroy a peer
/// reference this type's metadata.
package struct UnansweredData<C: Clock<Duration>>: Sendable {
	private let epoch: ClockEpoch<C>
	/// Offsets from the shared epoch.
	private(set) var nextDeadline: Deadline?

	init(clock: C) {
		self.init(epoch: ClockEpoch(clock: clock))
	}

	init(epoch: ClockEpoch<C>) {
		self.epoch = epoch
	}

	var nextDispatchRange: TimeRange<C.Instant>? {
		// Not `map(epoch.range)`: that closure boxes the epoch on every call.
		if let nextDeadline { epoch.range(nextDeadline) } else { nil }
	}

	/// Arms once per unanswered stretch, as `timersDataSent` does only when its
	/// timer is not pending. The range spans Go's 334 ms jitter.
	mutating func sentData() {
		guard nextDeadline == nil else { return }
		let now = epoch.now
		nextDeadline = Deadline(start: now + .seconds(15), end: now + .milliseconds(15_334))
	}

	/// Any authenticated packet from the peer, as `timersAnyAuthenticatedPacketReceived`.
	mutating func receivedAuthenticated() {
		nextDeadline = nil
	}

	mutating func takeDue(now: Duration) -> Bool {
		guard let deadline = nextDeadline, now >= deadline.start else { return false }
		nextDeadline = nil
		return true
	}
}
