// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@Suite("ManualClock", .timeLimit(.minutes(1)))
struct ManualClockTests {
	@Test func onlyAdvanceWakesSleepers() async {
		let clock = ManualClock()
		let deadline = clock.now.advanced(by: .seconds(5))
		await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				do {
					try await clock.sleep(until: deadline)
					return true
				} catch {
					return false
				}
			}
			await clock.waitForSleepers(1)
			await clock.advance(by: .seconds(4))
			#expect(await clock.pendingSleepCount == 1)
			await clock.advance(by: .seconds(1))
			#expect(await group.next() == true)
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test func pastDeadlineAndZeroSleepReturnImmediately() async throws(CancellationError) {
		let clock = ManualClock()
		let start = clock.now
		await clock.advance(by: .seconds(1))
		try await clock.sleep(until: start)
		try await clock.sleep(until: clock.now)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test func cancellationRemovesSleeper() async {
		let clock = ManualClock()
		await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				do {
					try await clock.sleep(until: clock.now.advanced(by: .seconds(5)))
					return false
				} catch {
					return error is CancellationError
				}
			}
			await clock.waitForSleepers(1)
			group.cancelAll()
			#expect(await group.next() == true)
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test func cancellationBeforeRegistration() async {
		let clock = ManualClock()
		await withTaskGroup(of: Bool.self) { group in
			group.cancelAll()
			group.addTask {
				do {
					try await clock.sleep(until: clock.now)
					return false
				} catch {
					return error is CancellationError
				}
			}
			#expect(await group.next() == true)
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test func multipleDeadlinesAndEqualDeadlines() async {
		let clock = ManualClock()
		let start = clock.now
		await withTaskGroup(of: Int.self) { group in
			for index in 1...3 {
				group.addTask {
					do {
						try await clock.sleep(until: start.advanced(by: .seconds(index == 3 ? 2 : 1)))
					} catch {
						Issue.record("Unexpected cancellation")
					}
					return index
				}
			}
			await clock.waitForSleepers(3)
			await clock.advance(by: .seconds(1))
			let first = await group.next()
			let second = await group.next()
			#expect(Set([first, second]) == Set([1, 2]))
			#expect(await clock.pendingSleepCount == 1)
			await clock.advance(by: .seconds(1))
			#expect(await group.next() == 3)
		}
	}
}
