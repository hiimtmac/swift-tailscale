// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import RuntimeSupport
import Synchronization
import Testing

@Suite("RuntimeSupport timeouts", .timeLimit(.minutes(1)))
struct TimeoutTests {
	enum Failure: Error, Equatable { case operation }

	@Test func operationWinsAndCancelsTimer() async throws(TimeoutError<Never>) {
		let clock = ManualClock()
		let value = try await clock.withTimeout(for: .seconds(5)) { 42 }
		#expect(value == 42)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test func deadlineWinsAndJoinsCancelledOperation() async {
		let clock = ManualClock()
		let cleanedUp = Mutex(false)
		await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				do throws(TimeoutError<CancellationError>) {
					try await clock.withTimeout(for: .seconds(5)) {
						() async throws(CancellationError) in
						defer { cleanedUp.withLock { $0 = true } }
						try await clock.sleep(until: clock.now.advanced(by: .seconds(100)))
					}
					return false
				} catch {
					if case .expired = error { return true }
					return false
				}
			}
			#expect(await clock.waitForSleepers(2))
			await clock.advance(by: .seconds(5))
			#expect(await group.next() == true)
			#expect(cleanedUp.withLock { $0 })
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test func preservesOperationError() async {
		let clock = ManualClock()
		do {
			try await clock.withTimeout(for: .seconds(5)) { () throws(Failure) in
				throw .operation
			}
			Issue.record("Expected the operation failure")
		} catch {
			if case .operation(let failure) = error {
				#expect(failure == .operation)
			} else {
				Issue.record("Wrong error category")
			}
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(arguments: [Duration.zero, .seconds(-1)])
	func expiredDeadlineDoesNotStartOperation(duration: Duration) async {
		let clock = ManualClock()
		do {
			try await clock.withTimeout(for: duration) { () async in
				Issue.record("An expired operation must not start")
			}
			Issue.record("Expected expiry")
		} catch {
			if case .expired = error {} else { Issue.record("Wrong error category") }
		}
	}

	@Test func parentCancellationJoinsBothChildren() async {
		let clock = ManualClock()
		await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				do throws(TimeoutError<CancellationError>) {
					try await clock.withTimeout(for: .seconds(5)) {
						() async throws(CancellationError) in
						try await clock.sleep(until: clock.now.advanced(by: .seconds(100)))
					}
					return false
				} catch {
					if case .cancelled = error { return true }
					return false
				}
			}
			#expect(await clock.waitForSleepers(2))
			group.cancelAll()
			#expect(await group.next() == true)
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test func cancellationBeforeEntry() async {
		let clock = ManualClock()
		await withTaskGroup(of: Bool.self) { group in
			group.cancelAll()
			group.addTask {
				do throws(TimeoutError<Never>) {
					try await clock.withTimeout(for: .seconds(5)) { () async in
						Issue.record("Cancelled work must not start")
					}
					return false
				} catch {
					if case .cancelled = error { return true }
					return false
				}
			}
			#expect(await group.next() == true)
		}
	}

	@Test func acceptsStandardClockWithoutWaiting() async throws(TimeoutError<Never>) {
		#expect(try await ContinuousClock().withTimeout(for: .seconds(30)) { 1 } == 1)
		#expect(try await SuspendingClock().withTimeout(for: .seconds(30)) { 2 } == 2)
	}
}
