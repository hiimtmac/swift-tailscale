// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Synchronization

// Shared identity is required by weak cancellation handles. The scheduler is the sole
// persistent strong owner; concurrent handle destruction may temporarily retain storage.
// A synchronous lock allows cancellation from deinit without spawning a task.
// Queue scans, movement and allocation run under the lock; hold time is not bounded.
// There is no user callback or suspension while holding the lock.
final class ScheduledStorage<Event: Sendable, Instant: InstantProtocol>: Sendable {
	private struct Entry: Sendable {
		let id: UInt64
		let when: TimeRange<Instant>
		let event: Event
	}

	private struct State: ~Copyable, Sendable {
		var nextID: UInt64 = 0
		// Descending start time: removing the tail dispatches in ascending start order.
		var events = UniqueArray<Entry>()

		// Searches and scans read one borrowed span: in unspecialized code each array
		// subscript requests generic metadata, nested per layer for the Apple 26 substitute.
		func partitionPoint(_ instant: Instant) -> Int {
			let events = events.span
			var low = 0
			var high = events.count
			while low < high {
				let middle = low + (high - low) / 2
				if events[middle].when.start > instant { low = middle + 1 } else { high = middle }
			}
			return low
		}
	}

	private let state = Mutex(State())

	func add(
		_ when: TimeRange<Instant>,
		event: consuming Event
	) -> UInt64 {
		state.withLock { [event] state in
			let id = state.nextID
			state.nextID += 1
			let index = state.partitionPoint(when.start)
			state.events.insert(Entry(id: id, when: when, event: event), at: index)
			return id
		}
	}

	func cancel(
		_ id: UInt64,
		startingAt start: Instant
	) {
		let removed = state.withLock { state -> Entry? in
			let first = state.partitionPoint(start)
			for index in first..<state.events.count {
				if state.events[index].when.start != start { break }
				if state.events[index].id == id { return state.events.remove(at: index) }
			}
			return nil
		}
		// Release payloads outside the lock: their destructors may cancel other events.
		withExtendedLifetime(removed) {}
	}

	func clear() {
		let removed = state.withLock { state in
			var removed = UniqueArray<Entry>()
			swap(&removed, &state.events)
			return removed
		}
		withExtendedLifetime(removed) {}
	}

	var nextDispatchRange: TimeRange<Instant>? {
		state.withLock { state in
			let events = state.events.span
			guard !events.isEmpty else { return nil }
			let start = events[events.count - 1].when.start
			var end = events[events.count - 1].when.end
			for index in events.indices.reversed() {
				let when = events[index].when
				if when.start > end { break }
				end = min(end, when.end)
			}
			return TimeRange(start: start, end: end)
		}
	}

	func dispatch(at now: Instant) -> UniqueArray<Event> {
		state.withLock { state in
			let count = state.events.count - state.partitionPoint(now)
			var dispatched = UniqueArray<Event>()
			dispatched.reserveCapacity(count)
			for _ in 0..<count { dispatched.append(state.events.removeLast().event) }
			return dispatched
		}
	}
}
