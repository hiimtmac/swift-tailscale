// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_time/src/lib.rs, proptests.
// Same generated domains/invariants; fixed seeds for replay.

import Compatibility
import RuntimeSupport
import Testing

@Suite("ts_time::proptests")
struct SchedulerPropertyTests {
	@Test("test_events")
	func events() {
		for seed in 0..<256 {
			var random = Generator(state: UInt64(seed))
			let clock = ManualClock()
			let scheduler = Scheduler<TimeRange<ManualClock.Instant>, ManualClock>(clock: clock)
			let count = 1 + random.next(99)
			for _ in 0..<count {
				let range = random.range()
				scheduler.addUncancelable(range, event: range)
			}
			var seen = 0
			var last = clock.now
			while let next = scheduler.nextDispatch {
				#expect(next > last)
				last = next
				let dispatched = scheduler.dispatch(at: next)
				for index in dispatched.indices {
					#expect(dispatched[index].contains(next))
					seen += 1
				}
			}
			#expect(seen == count)
		}
	}

	@Test("test_event_handles")
	func eventHandles() {
		for seed in 0..<1_000 {
			var random = Generator(state: UInt64(seed))
			let clock = ManualClock()
			let scheduler = Scheduler<Int, ManualClock>(clock: clock)
			var handles = UniqueArray<ScheduledHandle<Int, ManualClock.Instant>?>()
			var events: [TimeRange<ManualClock.Instant>?] = []
			var now = clock.now
			var cancelled = 0
			var forgotten = 0
			var dispatched = 0
			let count = 1 + random.next(99)
			for _ in 0..<count {
				switch random.next(4) {
				case 0:
					guard let next = scheduler.nextDispatch else { continue }
					now = max(next, now)
					let due = scheduler.dispatch(at: now)
					for index in due.indices {
						let id = due[index]
						if let range = events[id] {
							#expect(range.contains(now) || now > range.end)
							events[id] = nil
							dispatched += 1
						} else {
							Issue.record("Dispatched a cancelled or already dispatched event")
						}
					}
				case 1:
					let range = random.range()
					handles.append(scheduler.add(range, event: events.count))
					events.append(range)
				case 2:
					guard !events.isEmpty else { continue }
					let index = random.next(events.count)
					if let handle = handles[index].take() {
						handle.cancel()
						events[index] = nil
						cancelled += 1
					}
				default:
					guard !events.isEmpty else { continue }
					let index = random.next(events.count)
					if let handle = handles[index].take() {
						handle.forget()
						forgotten += 1
					}
				}
			}
			let pending = events.filter { $0 != nil }.count
			#expect(dispatched <= events.count)
			#expect(cancelled <= events.count)
			#expect(forgotten <= events.count)
			#expect(pending + dispatched <= events.count)
			#expect(pending + dispatched + cancelled >= events.count)
		}
	}

	private struct Generator {
		var state: UInt64

		mutating func next(_ upperBound: Int) -> Int {
			state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
			return Int((state >> 32) % UInt64(upperBound))
		}

		mutating func range() -> TimeRange<ManualClock.Instant> {
			let start = ManualClock.Instant().advanced(by: .milliseconds(1 + next(65_534)))
			return TimeRange(start: start, end: start.advanced(by: .milliseconds(next(65_536))))
		}
	}
}
