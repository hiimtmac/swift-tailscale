// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import RuntimeSupport
import Synchronization
import Testing

@Suite("RuntimeSupport cancellation races", .timeLimit(.minutes(1)))
struct RuntimeRaceTests {
	@Test func clockAdvanceRacesCancellation() async {
		for _ in 0..<256 {
			let clock = ManualClock()
			let deadline = clock.now.advanced(by: .seconds(1))
			await withTaskGroup(of: Void.self) { group in
				group.addTask {
					do { try await clock.sleep(until: deadline) } catch {}
				}
				#expect(await clock.waitForSleepers(1))
				group.addTask { await clock.advance(by: .seconds(1)) }
				group.cancelAll()
			}
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test func handleCancellationRacesDispatch() async {
		for _ in 0..<256 {
			let clock = ManualClock()
			let scheduler = Scheduler<Int, ManualClock>(clock: clock)
			let range = TimeRange(start: clock.now, end: clock.now)
			let pending = Mutex<ScheduledHandle<Int, ManualClock.Instant>?>(
				scheduler.add(range, event: 7)
			)
			await withTaskGroup(of: Void.self) { group in
				group.addTask { pending.withLock { $0.take() }?.cancel() }
				let due = scheduler.dispatch()
				#expect(due.count <= 1)
				if !due.isEmpty { #expect(due[0] == 7) }
			}
			#expect(scheduler.nextDispatch == nil)
		}
	}

	@Test func observerCancellationDoesNotLeak() async {
		let clock = ManualClock()
		await withTaskGroup(of: Bool.self) { group in
			group.addTask { await clock.waitForSleepers(1) }
			group.cancelAll()
			#expect(await group.next() == false)
		}
		#expect(await clock.pendingSleepCount == 0)
	}
}
