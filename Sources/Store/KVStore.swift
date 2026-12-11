// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Serializes synchronous transactions without blocking an executor thread on a database lock.
/// Run runNotifications() as a child task while serving subscribers to drive timed retries.
@usableFromInline
package actor KVStore<Schema: StoreSchema, C: Clock> where C.Duration == Duration {
	@usableFromInline
	final var database = StoreDatabase<Schema>(notificationsEnabled: true)
	@usableFromInline
	let clock: C
	@usableFromInline
	let channelCapacity: Int
	@usableFromInline
	let retryInterval: Duration
	@usableFromInline
	let retryLimit: Int
	@usableFromInline
	var channels: [Subscriber: NotificationChannel<C.Instant>] = [:]
	@usableFromInline
	let wakeups: AsyncStream<Void>
	@usableFromInline
	let wake: AsyncStream<Void>.Continuation
	@usableFromInline
	let shutdown: AsyncStream<Void>
	@usableFromInline
	let shutdownSignal: AsyncStream<Void>.Continuation
	@usableFromInline
	var running = false
	@usableFromInline
	var stopped = false

	@inlinable
	package init(
		clock: C,
		// Defaults are ts_kv_store_tokio's CHANNEL_CAPACITY, RETRY_TIME and MAX_RETRIES.
		channelCapacity: Int = 32,
		retryInterval: Duration = .milliseconds(100),
		retryLimit: Int = 10
	) {
		precondition(channelCapacity > 0 && retryInterval > .zero && retryLimit > 0)
		self.clock = clock
		self.channelCapacity = channelCapacity
		self.retryInterval = retryInterval
		self.retryLimit = retryLimit
		(wakeups, wake) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))
		(shutdown, shutdownSignal) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))
	}

	/// The subscription lifetime ends with this closure, including throws and cancellation.
	@inlinable
	package func withSubscriber<R: Sendable>(
		owner: String,
		_ body: @Sendable (Subscriber, AsyncStream<StoreNotification>) async throws(StoreError) -> R
	) async throws(StoreError) -> R {
		guard !stopped else { throw .missingNotifier }
		let subscriber = database.registerSubscriber(owner: owner)
		let (stream, continuation) = AsyncStream<StoreNotification>.makeStream(
			bufferingPolicy: .bufferingOldest(channelCapacity)
		)
		channels[subscriber] = NotificationChannel(continuation: continuation)
		defer { removeSubscriber(subscriber) }
		return try await body(subscriber, stream)
	}

	@inlinable
	package func subscribe<S: SingletonDescriptor>(
		_ singleton: S.Type,
		subscriber: Subscriber,
		notifyCurrent: Bool = false
	) throws(StoreError) -> Subscription where S.Schema == Schema {
		let subscription = try database.subscribe(
			singleton,
			subscriber: subscriber,
			notifyCurrent: notifyCurrent
		)
		enqueueNotifications()
		return subscription
	}

	@inlinable
	package func subscribe<T: TableDescriptor>(
		_ table: T.Type,
		subscriber: Subscriber,
		key: T.Key? = nil,
		notifyCurrent: Bool = false
	) throws(StoreError) -> Subscription where T.Schema == Schema {
		let subscription = try database.subscribe(
			table,
			subscriber: subscriber,
			key: key,
			notifyCurrent: notifyCurrent
		)
		enqueueNotifications()
		return subscription
	}

	@inlinable
	package func subscribeGlobal(subscriber: Subscriber) throws(StoreError) -> Subscription {
		try database.subscribeGlobal(subscriber: subscriber)
	}

	@inlinable
	package func unsubscribe<S: SingletonIdentity>(
		_ singleton: S.Type,
		subscription: Subscription
	) where S.Schema == Schema {
		database.unsubscribe(singleton, subscription: subscription)
	}

	@inlinable
	package func unsubscribe<T: TableDescriptor>(
		_ table: T.Type,
		subscription: Subscription
	) where T.Schema == Schema {
		database.unsubscribe(table, subscription: subscription)
	}

	@inlinable
	package func unsubscribeGlobal(_ subscription: Subscription) {
		database.unsubscribeGlobal(subscription)
	}

	@inlinable
	package func removeSubscriber(_ subscriber: Subscriber) {
		channels.removeValue(forKey: subscriber)?.continuation.finish()
		database.removeSubscriber(subscriber)
	}

	@inlinable
	final func enqueueNotifications() {
		for batch in database.takeNotifications() {
			for (subscription, notifications) in batch {
				channels[subscription.subscriber]?.append(contentsOf: notifications)
			}
		}
		flushNotifications()
		if channels.values.contains(where: \.hasPending) { wake.yield(()) }
	}

	/// Also called after commits, so a busy writer can retry without spending retry allowance early.
	@inlinable
	func flushNotifications() {
		// Unsubscribed commits have nothing to retry; avoid consulting the clock.
		guard !channels.isEmpty else { return }
		let now = clock.now
		for subscriber in Array(channels.keys) {
			var channel = channels.removeValue(forKey: subscriber)!
			if channel.flush(now: now, retryInterval: retryInterval, retryLimit: retryLimit) {
				channels[subscriber] = channel
			} else {
				channel.continuation.finish()
				database.removeSubscriber(subscriber)
			}
		}
	}

	@inlinable
	var subscriberCount: Int { channels.count }

	/// This method owns no detached or unstructured task. Its caller owns its lifetime.
	@inlinable
	package func runNotifications() async throws(StoreError) {
		guard !stopped else { return }
		precondition(!running, "Only one notification runner may be active")
		running = true
		defer { finishNotifications() }
		do {
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await self.retryNotifications() }
				group.addTask { [shutdown] in
					var iterator = shutdown.makeAsyncIterator()
					_ = await iterator.next()
				}
				defer { group.cancelAll() }
				_ = try await group.next()
			}
		} catch let error as StoreError {
			throw error
		} catch {
			if !Task.isCancelled { throw .clockFailed }
		}
	}

	@inlinable
	func retryNotifications() async throws(StoreError) {
		for await _ in wakeups {
			while !Task.isCancelled,
				let deadline = channels.values.compactMap({ channel in
					channel.hasPending ? channel.lastFailure?.advanced(by: retryInterval) : nil
				}).min()
			{
				do {
					try await clock.sleep(until: deadline, tolerance: nil)
				} catch {
					if Task.isCancelled { return }
					throw .clockFailed
				}
				flushNotifications()
			}
			if Task.isCancelled { return }
		}
	}

	@inlinable
	package func finishNotifications() {
		stopped = true
		shutdownSignal.finish()
		wake.finish()
		for subscriber in Array(channels.keys) { removeSubscriber(subscriber) }
		database.stopNotifications()
	}
}

// Extension entry points use direct dispatch so downstream schemas specialize.
// The non-inlined transaction avoids enlarging asynchronous caller frames.
// Keep the serialized initializers and final database access together with this
// boundary (`Sources/Store/Store.docc/StoreSchemas.md`); measured alternatives
// were rejected.
extension KVStore {
	@inlinable
	package func snapshot() -> StoreSnapshot<Schema> {
		database.read
	}

	@inlinable
	@inline(never)
	package func transaction<R: Sendable>(
		owner: String,
		rollback: StoreRollbackPolicy = .adaptive,
		_ body: @Sendable (inout StoreTransaction<Schema>) throws(StoreError) -> R
	) throws(StoreError) -> R {
		let result = try database.transaction(owner: owner, rollback: rollback, body)
		enqueueNotifications()
		return result
	}
}
