// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_time/src/lib.rs.

import Compatibility
import RuntimeSupport
import Testing

@Suite("ts_time::tests")
struct SchedulerTests {
	@Test("test_basic")
	func basic() {
		let clock = ManualClock()
		let scheduler = Scheduler<Int, ManualClock>(clock: clock)
		let range = TimeRange(start: clock.now, end: clock.now)
		let handle = scheduler.add(range, event: 0)
		checkNext(scheduler, range: range, events: [0])
		checkEmpty(scheduler)
		handle.forget()
		scheduler.add(range, event: 0).forget()
		checkNext(scheduler, range: range, events: [0])
		checkEmpty(scheduler)
		scheduler.addUncancelable(range, event: 0)
		checkNext(scheduler, range: range, events: [0])
		checkEmpty(scheduler)
	}

	@Test("test_cancel")
	func cancel() {
		let clock = ManualClock()
		let scheduler = Scheduler<Int, ManualClock>(clock: clock)
		let range = TimeRange(start: clock.now, end: clock.now)
		scheduler.add(range, event: 0).cancel()
		checkEmpty(scheduler)
		let handle = scheduler.add(range, event: 0)
		checkNext(scheduler, range: range, events: [0])
		checkEmpty(scheduler)
		handle.cancel()
		checkEmpty(scheduler)
	}

	@Test("test_many")
	func many() {
		let clock = ManualClock()
		let scheduler = Scheduler<Int, ManualClock>(clock: clock)
		for (index, bounds) in [(1, 9), (2, 8), (3, 7), (4, 6), (5, 5), (2, 4)].enumerated() {
			scheduler.addUncancelable(range(clock, bounds.0, bounds.1), event: index)
		}
		checkNext(scheduler, range: range(clock, 1, 4), events: [0, 1, 2, 3, 5])
		checkNext(scheduler, range: range(clock, 5, 5), events: [4])
		checkEmpty(scheduler)
	}

	private func range(
		_ clock: ManualClock,
		_ start: Int,
		_ end: Int
	) -> TimeRange<ManualClock.Instant> {
		TimeRange(
			start: clock.now.advanced(by: .seconds(start)),
			end: clock.now.advanced(by: .seconds(end))
		)
	}

	private func checkNext(
		_ scheduler: borrowing Scheduler<Int, ManualClock>,
		range: TimeRange<ManualClock.Instant>,
		events: Set<Int>
	) {
		#expect(scheduler.nextDispatchRange == range)
		#expect(scheduler.nextDispatch == range.end)
		let dispatched = scheduler.dispatch(at: range.end)
		var actual = Set<Int>()
		for index in dispatched.indices { actual.insert(dispatched[index]) }
		#expect(actual == events)
	}

	private func checkEmpty(_ scheduler: borrowing Scheduler<Int, ManualClock>) {
		#expect(scheduler.nextDispatch == nil)
		#expect(scheduler.nextDispatchRange == nil)
	}
}

@Suite("RuntimeSupport scheduler behavior")
struct SchedulerBehaviorTests {
	@Test func injectedTimeAndInclusiveBounds() async {
		let clock = ManualClock()
		let scheduler = Scheduler<Int, ManualClock>(clock: clock)
		let range = TimeRange(
			start: clock.now.advanced(by: .seconds(1)),
			end: clock.now.advanced(by: .seconds(3))
		)
		#expect(range.duration == .seconds(2))
		#expect(range.contains(range.start))
		#expect(range.contains(range.end))
		#expect(!range.contains(clock.now))
		scheduler.addUncancelable(range, event: 1)
		let empty = scheduler.dispatch().isEmpty
		#expect(empty)
		await clock.advance(by: .seconds(1))
		#expect(scheduler.dispatch().count == 1)
		#expect(scheduler.nextDispatch == nil)
	}

	@Test func droppedHandleCancelsAndClearInvalidatesOldHandles() {
		let clock = ManualClock()
		let scheduler = Scheduler<Int, ManualClock>(clock: clock)
		let range = TimeRange(start: clock.now, end: clock.now)
		do {
			let handle = scheduler.add(range, event: 1)
			#expect(scheduler.nextDispatch == clock.now)
			withExtendedLifetime(handle) {}
		}
		#expect(scheduler.nextDispatch == nil)
		let old = scheduler.add(range, event: 1)
		scheduler.clear()
		scheduler.addUncancelable(range, event: 2)
		old.cancel()
		let dispatched = scheduler.dispatch()
		#expect(dispatched.count == 1)
		#expect(dispatched[0] == 2)
	}

	@Test func handleCanOutliveScheduler() {
		let clock = ManualClock()

		func makeHandle() -> ScheduledHandle<Int, ManualClock.Instant> {
			let scheduler = Scheduler<Int, ManualClock>(clock: clock)
			return scheduler.add(TimeRange(start: clock.now, end: clock.now), event: 0)
		}

		makeHandle().cancel()
	}

	@Test func acceptsBothStandardClocks() {
		let continuous = Scheduler<Int, ContinuousClock>(clock: ContinuousClock())
		let suspending = Scheduler<Int, SuspendingClock>(clock: SuspendingClock())
		#expect(continuous.nextDispatch == nil)
		#expect(suspending.nextDispatch == nil)
	}
}
