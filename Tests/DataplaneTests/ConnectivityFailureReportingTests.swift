// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@Suite("Connectivity child failure supervision", .timeLimit(.minutes(1)))
struct ConnectivityFailureReportingTests {
	private enum Failure: Error, Equatable {
		case injected
	}

	@Test("A nested child error cancels a parent blocked in its receive loop")
	func reportsBeforeTimeout() async {
		let clock = PeerManualClock()
		let (failures, report) = AsyncStream<any Error>.makeStream(bufferingPolicy: .bufferingOldest(1))
		let (blocked, receive) = AsyncStream<Void>.makeStream()
		defer {
			report.finish()
			receive.finish()
		}
		await #expect(throws: Failure.injected) {
			try await withThrowingTaskGroup(of: Void.self) { outer in
				defer { outer.cancelAll() }
				outer.addTask {
					var iterator = failures.makeAsyncIterator()
					if let error = await iterator.next() { throw error }
				}
				outer.addTask {
					await withThrowingTaskGroup(of: Void.self) { children in
						defer { children.cancelAll() }
						children.addReportingTask(to: report) {
							#expect(await clock.waitForSleepers(1))
							throw Failure.injected
						}
						var iterator = blocked.makeAsyncIterator()
						_ = await iterator.next()
						#expect(Task.isCancelled)
					}
				}
				outer.addTask { try await clock.sleep(for: .seconds(90)) }
				_ = try await outer.next()
			}
		}
		#expect(clock.now.offset == .zero)
		#expect(await clock.pendingSleepCount == 0)
	}
}
