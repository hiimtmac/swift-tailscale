// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import RuntimeSupport
import Testing

@Suite("RuntimeSupport clock failures", .timeLimit(.minutes(1)))
struct ClockFailureTests {
	private enum Failure: Error { case unavailable }

	private struct FailingClock: Clock {
		var now: ManualClock.Instant { .init() }
		var minimumResolution: Duration { .nanoseconds(1) }

		func sleep(
			until deadline: ManualClock.Instant,
			tolerance: Duration?
		) async throws(Failure) {
			throw .unavailable
		}
	}

	@Test func clockFailureIsNotTimeout() async {
		let operationClock = ManualClock()
		do throws(TimeoutError<CancellationError>) {
			try await FailingClock().withTimeout(for: .seconds(1)) {
				() async throws(CancellationError) in
				try await operationClock.sleep(until: operationClock.now.advanced(by: .seconds(100)))
			}
			Issue.record("Expected clock failure")
		} catch {
			if case .clock(let cause) = error {
				#expect(cause is Failure)
			} else {
				Issue.record("Clock failure was misclassified")
			}
		}
		#expect(await operationClock.pendingSleepCount == 0)
	}
}
