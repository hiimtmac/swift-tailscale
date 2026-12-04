// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_runtime/src/task.rs.
// Native structured task scope replaces Kameo actor + abort-on-drop task ownership.

import Synchronization
import Testing

@Suite("ts_runtime::task::test", .timeLimit(.minutes(1)))
struct TaskLifetimeTests {
	@Test("kill_stops_task")
	func cancellationStopsTask() async {
		let clock = ManualClock()
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingOldest(1))
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				defer { continuation.finish() }
				while !Task.isCancelled {
					continuation.yield(())
					do { try await clock.sleep(until: clock.now.advanced(by: .seconds(1))) } catch {
						break
					}
				}
			}
			var iterator = stream.makeAsyncIterator()
			for _ in 0..<5 {
				#expect(await iterator.next() != nil)
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(1))
			}
			// The sixth message is buffered before cancellation, as in the Rust test.
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
			await group.waitForAll()
			#expect(await iterator.next() != nil)
			#expect(await iterator.next() == nil)
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("task_complete_stops_actor")
	func completionEndsScope() async {
		let clock = ManualClock()
		let completed = Mutex(false)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do { try await clock.sleep(until: clock.now.advanced(by: .seconds(1))) } catch {
					Issue.record("Unexpected cancellation")
				}
				completed.withLock { $0 = true }
			}
			#expect(await clock.waitForSleepers(1))
			#expect(!completed.withLock { $0 })
			await clock.advance(by: .seconds(1))
		}
		#expect(completed.withLock { $0 })
	}

	@Test("task_panic_stops_actor")
	func failureEndsScope() async {
		// Swift traps terminate the process; a thrown error is the recoverable task failure
		// that corresponds to a Rust panic caught by the actor's supervisor.
		enum Failure: Error { case worker }
		let clock = ManualClock()
		do {
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					try await clock.sleep(until: clock.now.advanced(by: .seconds(1)))
					throw Failure.worker
				}
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(1))
				try await group.next()
			}
			Issue.record("Expected worker failure")
		} catch {
			#expect(error is Failure)
		}
		#expect(await clock.pendingSleepCount == 0)
	}
}
