// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
@testable import DataplaneNative
import NIOCore
import Synchronization
import Testing
import Transport
@testable import TransportNative

@testable import Control
@testable import Dataplane

@Suite("STUN clock failure ownership", .timeLimit(.minutes(1)))
struct STUNClockFailureTests {
	@Test("Clock failure terminates periodic waits and probes and joins child work", arguments: [false, true])
	func failure(probing: Bool) async {
		let (events, report) = AsyncStream<Bool>.makeStream()
		let clock = FailingClock(retried: report)
		let senderClock = PeerManualClock()
		let senderJoined = Atomic(false)
		let runtime = STUNRuntime(
			clock: clock,
			control: ControlLifecycle(request: MapRequest()),
			transport: UnderlayTransportID(1)
		)
		if probing { await runtime.update(map: DerpMap.stunMap()) }
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(STUNError) {
					try await runtime.run(send: { _, _ throws(STUNError) in
						defer { senderJoined.store(true, ordering: .releasing) }
						do {
							try await senderClock.sleep(for: .seconds(60))
						} catch {
							throw .cancelled
						}
					})
					Issue.record("Expected clock failure")
				} catch {
					// The original implementation retries; cancellation lets the red
					// regression finish without a wall-clock timeout or a busy loop.
					if !Task.isCancelled {
						#expect(error == .clockFailed)
					}
				}
				report.yield(true)
			}
			var iterator = events.makeAsyncIterator()
			#expect(await iterator.next() == true)
			group.cancelAll()
		}
		#expect(await clock.calls == 1)
		#expect(await runtime.pendingCount == 0)
		#expect(await senderClock.pendingSleepCount == 0)
		#expect(senderJoined.load(ordering: .acquiring) == probing)
	}

	private actor FailingClock: Clock {
		enum Failure: Error { case unavailable }
		let retried: AsyncStream<Bool>.Continuation
		nonisolated let suspension = PeerManualClock()
		private(set) var calls = 0

		init(retried: AsyncStream<Bool>.Continuation) {
			self.retried = retried
		}

		nonisolated var now: PeerManualClock.Instant { suspension.now }
		nonisolated var minimumResolution: Duration { .nanoseconds(1) }

		func sleep(
			until deadline: PeerManualClock.Instant,
			tolerance: Duration?
		) async throws(Failure) {
			calls += 1
			if calls > 1 {
				retried.yield(false)
				do {
					try await suspension.sleep(until: deadline, tolerance: tolerance)
				} catch {
					// The regression cancels the unexpected second wait after recording it.
				}
			}
			throw .unavailable
		}
	}
}
