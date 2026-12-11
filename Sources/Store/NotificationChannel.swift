// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import DequeModule

/// A bounded stream plus the reference's ordered retry queue.
/// The queue can grow while a subscriber makes progress, as in ts_kv_store_tokio.
@usableFromInline
struct NotificationChannel<Instant: InstantProtocol> where Instant.Duration == Duration {
	@inlinable
	init(continuation: AsyncStream<StoreNotification>.Continuation) {
		self.continuation = continuation
	}
	@usableFromInline
	let continuation: AsyncStream<StoreNotification>.Continuation
	@usableFromInline
	var queue: Deque<StoreNotification> = []
	@usableFromInline
	var lastFailure: Instant?
	@usableFromInline
	var failures = 0

	@inlinable
	var hasPending: Bool { !queue.isEmpty }

	/// False means the subscriber is disconnected or has exhausted its spaced retries.
	@inlinable
	mutating func flush(
		now: Instant,
		retryInterval: Duration,
		retryLimit: Int
	) -> Bool {
		while let notification = queue.first {
			switch continuation.yield(notification) {
			case .enqueued:
				queue.removeFirst()
				failures = 0
				lastFailure = nil
			case .dropped:
				if lastFailure == nil || lastFailure!.duration(to: now) >= retryInterval {
					failures += 1
					lastFailure = now
				}
				return failures < retryLimit
			case .terminated:
				return false
			@unknown default:
				return false
			}
		}
		queue.removeAll(keepingCapacity: false)
		return true
	}

	@inlinable
	mutating func append(contentsOf notifications: [StoreNotification]) {
		queue.append(contentsOf: notifications)
	}
}
