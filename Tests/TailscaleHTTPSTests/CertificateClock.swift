// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformFoundation
import Synchronization

/// Actor-owned test time. Atomic<Duration> supplies the synchronous Clock.now witness.
/// AsyncStream owns cancellation-aware suspension; no unstructured tasks or wall-clock waits.
actor CertificateClock: Clock {
	nonisolated let epoch = Date()

	nonisolated var date: Date {
		let parts = now.offset.components
		return epoch.addingTimeInterval(Double(parts.seconds) + Double(parts.attoseconds) / 1e18)
	}
	struct Instant: InstantProtocol {
		var offset: Duration = .zero

		func advanced(by duration: Duration) -> Self {
			Self(offset: offset + duration)
		}

		func duration(to other: Self) -> Duration {
			other.offset - offset
		}

		static func < (
			lhs: Self,
			rhs: Self
		) -> Bool {
			lhs.offset < rhs.offset
		}
	}

	private enum Request {
		case sleep(Instant, AsyncStream<Void>.Continuation)
		case observer(Int, AsyncStream<Void>.Continuation)

		var continuation: AsyncStream<Void>.Continuation {
			switch self {
			case .sleep(_, let continuation), .observer(_, let continuation): continuation
			}
		}
	}

	private nonisolated let offset = Atomic<Duration>(.zero)
	private var nextID: UInt64 = 0
	private var requests: [UInt64: Request] = [:]

	nonisolated var now: Instant { Instant(offset: offset.load(ordering: .acquiring)) }
	nonisolated var minimumResolution: Duration { .nanoseconds(1) }

	var pendingSleepCount: Int {
		requests.values.reduce(0) { count, request in
			if case .sleep = request { count + 1 } else { count }
		}
	}

	func advance(by duration: Duration) {
		precondition(duration >= .zero)
		let instant = now.advanced(by: duration)
		offset.store(instant.offset, ordering: .releasing)
		let ids = requests.compactMap { id, request in
			if case .sleep(let deadline, _) = request, deadline <= instant { id } else { nil }
		}
		for id in ids { complete(id) }
	}

	func sleep(
		until deadline: Instant,
		tolerance: Duration? = nil
	) async throws(CancellationError) {
		guard !Task.isCancelled else { throw CancellationError() }
		guard deadline > now else { return }
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		let id = register(.sleep(deadline, continuation))
		notifyObservers()
		var iterator = stream.makeAsyncIterator()
		let signal: Void? = await iterator.next()
		requests.removeValue(forKey: id)
		guard signal != nil, !Task.isCancelled else { throw CancellationError() }
	}

	/// Readiness barrier, not an executor-settling heuristic.
	@discardableResult
	func waitForSleepers(_ count: Int) async -> Bool {
		precondition(count >= 0)
		guard !Task.isCancelled else { return false }
		guard pendingSleepCount < count else { return true }
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		let id = register(.observer(count, continuation))
		var iterator = stream.makeAsyncIterator()
		let signal: Void? = await iterator.next()
		requests.removeValue(forKey: id)
		return signal != nil && !Task.isCancelled
	}

	private func register(_ request: Request) -> UInt64 {
		let id = nextID
		nextID += 1
		requests[id] = request
		return id
	}

	private func notifyObservers() {
		let count = pendingSleepCount
		let ids = requests.compactMap { id, request in
			if case .observer(let wanted, _) = request, wanted <= count { id } else { nil }
		}
		for id in ids { complete(id) }
	}

	private func complete(_ id: UInt64) {
		guard let request = requests.removeValue(forKey: id) else { return }
		request.continuation.yield(())
		request.continuation.finish()
	}
}
