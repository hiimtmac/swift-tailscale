// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
struct StoreSubscriptions {
	@inlinable
	init(enabled: Bool) {
		self.enabled = enabled
	}
	@usableFromInline
	var enabled: Bool
	@usableFromInline
	var nextSubscriber: UInt64 = 0
	@usableFromInline
	var nextSubscription: UInt64 = 0
	@usableFromInline
	var subscribers: [Subscriber: String] = [:]
	@usableFromInline
	var filters: [Subscription: SubscriptionFilter] = [:]

	@inlinable
	mutating func register(owner: String) -> Subscriber {
		nextSubscriber += 1
		let subscriber = Subscriber(rawValue: nextSubscriber)
		subscribers[subscriber] = owner
		return subscriber
	}

	@inlinable
	mutating func subscribe(
		subscriber: Subscriber,
		filter: SubscriptionFilter
	) throws(StoreError) -> Subscription {
		guard enabled else { throw .missingNotifier }
		guard subscribers[subscriber] != nil else { throw .unknownSubscriber }
		nextSubscription += 1
		let subscription = Subscription(rawValue: nextSubscription, subscriber: subscriber)
		filters[subscription] = filter
		return subscription
	}

	@inlinable
	mutating func remove(_ subscriber: Subscriber) {
		subscribers.removeValue(forKey: subscriber)
		filters = filters.filter { $0.key.subscriber != subscriber }
	}

	@inlinable
	mutating func unsubscribe(
		_ subscription: Subscription,
		collection: ObjectIdentifier?
	) {
		guard let filter = filters[subscription], filter.collection == collection else { return }
		filters.removeValue(forKey: subscription)
	}

	@inlinable
	func hasSubscribers(_ collection: ObjectIdentifier) -> Bool {
		filters.values.contains { $0.collection == nil || $0.collection == collection }
	}

	@inlinable
	func collect(
		collection: ObjectIdentifier,
		_ events: (any Sendable?) -> [StoreNotification]
	) -> NotificationBatch {
		guard enabled else { return [:] }
		var result: NotificationBatch = [:]
		for (subscription, filter) in filters
		where filter.collection == nil || filter.collection == collection {
			let notifications = events(filter.key)
			if !notifications.isEmpty { result[subscription] = notifications }
		}
		return result
	}

	@inlinable
	func collect<T: TableDescriptor>(
		_ table: T.Type,
		events: [T.Key: WatchedEvent<T.Value>]
	) -> NotificationBatch {
		collect(collection: ObjectIdentifier(table)) { key in
			TableChanges<T>.process(events, key: key as? T.Key).map { .table(table, $0) }
		}
	}

	@inlinable
	func collect<S: SingletonIdentity>(
		_ singleton: S.Type,
		event: SingletonEvent<S.Value>
	) -> NotificationBatch {
		collect(collection: ObjectIdentifier(singleton)) { _ in [.singleton(singleton, event)] }
	}
}

extension StoreDatabase {
	@inlinable
	mutating func registerSubscriber(owner: String) -> Subscriber {
		subscriptions.register(owner: owner)
	}

	@inlinable
	mutating func removeSubscriber(_ subscriber: Subscriber) {
		subscriptions.remove(subscriber)
	}

	@inlinable
	mutating func subscribeGlobal(subscriber: Subscriber) throws(StoreError) -> Subscription {
		try subscriptions.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
	}

	@inlinable
	mutating func subscribe<S: SingletonDescriptor>(
		_ singleton: S.Type,
		subscriber: Subscriber,
		notifyCurrent: Bool = false
	) throws(StoreError) -> Subscription where S.Schema == Schema {
		let subscription = try subscriptions.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(singleton))
		)
		if notifyCurrent, let value = read.get(singleton) {
			pendingNotifications.append([
				subscription: [.singleton(singleton, .upsert(S.includesNotificationValue ? value : nil))]
			])
		}
		return subscription
	}

	@inlinable
	mutating func subscribe<T: TableDescriptor>(
		_ table: T.Type,
		subscriber: Subscriber,
		key: T.Key? = nil,
		notifyCurrent: Bool = false
	) throws(StoreError) -> Subscription where T.Schema == Schema {
		let subscription = try subscriptions.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(table), key: key)
		)
		if notifyCurrent, let key, let value = read.get(table, key: key) {
			pendingNotifications.append([
				subscription: [.table(table, .keyUpsert(key, T.includesNotificationValue ? value : nil))]
			])
		}
		return subscription
	}

	@inlinable
	mutating func unsubscribeGlobal(_ subscription: Subscription) {
		subscriptions.unsubscribe(subscription, collection: nil)
	}

	@inlinable
	mutating func unsubscribe<S: SingletonIdentity>(
		_ singleton: S.Type,
		subscription: Subscription
	) where S.Schema == Schema {
		subscriptions.unsubscribe(subscription, collection: ObjectIdentifier(singleton))
	}

	@inlinable
	mutating func unsubscribe<T: TableDescriptor>(
		_ table: T.Type,
		subscription: Subscription
	) where T.Schema == Schema {
		subscriptions.unsubscribe(subscription, collection: ObjectIdentifier(table))
	}

	@inlinable
	mutating func stopNotifications() {
		subscriptions.enabled = false
		pendingNotifications.removeAll()
	}

	@inlinable
	mutating func takeNotifications() -> [NotificationBatch] {
		let result = pendingNotifications
		pendingNotifications = []
		return result
	}
}
