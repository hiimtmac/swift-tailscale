// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An inclusive interval of offsets from a ``ClockEpoch``'s origin.
///
/// `Duration` is frozen, so storing, comparing and testing an optional range for
/// `nil` compiles to direct code. Ranges of a resilient instant, such as
/// `ContinuousClock.Instant`, need runtime metadata and value-witness calls for
/// the same operations even in specialized code; timers that are queried per peer
/// or per packet keep offsets and convert at their boundary.
package struct Deadline: Equatable, Sendable {
	package let start: Duration
	package let end: Duration

	package init(start: Duration, end: Duration) {
		precondition(start <= end)
		self.start = start
		self.end = end
	}

	/// The earliest-start/earliest-end merge of ``TimeRange``, returning an operand
	/// unchanged when it already contains the result.
	package static func earliest(_ first: Deadline?, _ second: Deadline?) -> Deadline? {
		guard let first else { return second }
		guard let second else { return first }
		if first.start <= second.start, first.end <= second.end { return first }
		if second.start <= first.start, second.end <= first.end { return second }
		return Deadline(start: min(first.start, second.start), end: min(first.end, second.end))
	}
}

/// A clock and the instant its offsets count from. Timers that must compare
/// deadlines share one epoch.
package struct ClockEpoch<C: Clock<Duration>>: Sendable {
	package let clock: C
	package let origin: C.Instant

	package init(clock: C) {
		self.clock = clock
		origin = clock.now
	}

	/// The current offset from `origin`; negative only if the clock moves backwards.
	package var now: Duration { origin.duration(to: clock.now) }

	package func offset(of instant: C.Instant) -> Duration {
		origin.duration(to: instant)
	}

	package func instant(at offset: Duration) -> C.Instant {
		origin.advanced(by: offset)
	}

	package func range(_ deadline: Deadline) -> TimeRange<C.Instant> {
		TimeRange(start: instant(at: deadline.start), end: instant(at: deadline.end))
	}
}
