// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility

/// Synchronous event bookkeeping, owned by the enclosing service/task.
/// The caller sleeps on the injected clock and dispatches at the returned deadline.
/// This type does not start tasks or keep a previously read deadline up to date.
package struct Scheduler<Event: Sendable, C: Clock<Duration>>: ~Copyable, Sendable {
	package let clock: C
	private let storage = ScheduledStorage<Event, C.Instant>()

	package init(clock: C) {
		self.clock = clock
	}

	package func add(
		_ when: TimeRange<C.Instant>,
		event: consuming Event
	) -> ScheduledHandle<Event, C.Instant> {
		let id = storage.add(when, event: event)
		return ScheduledHandle(storage: storage, id: id, start: when.start)
	}

	package func addUncancelable(
		_ when: TimeRange<C.Instant>,
		event: consuming Event
	) {
		_ = storage.add(when, event: event)
	}

	package func clear() {
		storage.clear()
	}

	package var nextDispatchRange: TimeRange<C.Instant>? { storage.nextDispatchRange }
	package var nextDispatch: C.Instant? { nextDispatchRange?.end }

	package func dispatch() -> UniqueArray<Event> {
		dispatch(at: clock.now)
	}

	package func dispatch(at now: C.Instant) -> UniqueArray<Event> {
		storage.dispatch(at: now)
	}
}
