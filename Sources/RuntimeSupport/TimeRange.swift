// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An inclusive interval in one clock's instant domain.
package struct TimeRange<Instant: InstantProtocol>: Equatable, Sendable {
	package let start: Instant
	package let end: Instant

	package init(
		start: Instant,
		end: Instant
	) {
		precondition(start <= end)
		self.start = start
		self.end = end
	}

	package var duration: Instant.Duration { start.duration(to: end) }

	package func contains(_ instant: Instant) -> Bool {
		start <= instant && instant <= end
	}
}
