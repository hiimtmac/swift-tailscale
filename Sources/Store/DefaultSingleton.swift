// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension StoreSnapshot {
	@inlinable
	package func get<S: DefaultSingletonDescriptor>(_ singleton: S.Type) -> S.Value where S.Schema == Schema {
		schema[keyPath: S.path]
	}

	@inlinable
	package func with<S: DefaultSingletonDescriptor, R>(
		_ singleton: S.Type,
		_ body: (borrowing S.Value) -> R
	) -> R where S.Schema == Schema {
		body(get(singleton))
	}
}

@usableFromInline
struct DefaultSingletonUndo<S: DefaultSingletonDescriptor>: StoreUndo {
	@usableFromInline typealias Schema = S.Schema
	@usableFromInline let previous: S.Value

	@inlinable
	init(previous: S.Value) { self.previous = previous }

	@inlinable
	func apply(to snapshot: inout StoreSnapshot<Schema>) {
		snapshot.schema[keyPath: S.path] = previous
	}
}

@usableFromInline
struct DefaultSingletonChanges<S: DefaultSingletonDescriptor>: AnyStoreChanges {
	@usableFromInline typealias Schema = S.Schema
	@inlinable init() {}
	@inlinable var collection: ObjectIdentifier { ObjectIdentifier(S.self) }

	@inlinable
	func notifications(
		before: StoreSnapshot<Schema>,
		after: StoreSnapshot<Schema>,
		key: any Sendable?
	) -> [StoreNotification] {
		[.singleton(S.self, .upsert(S.includesNotificationValue ? after.get(S.self) : nil))]
	}
}

extension StoreTransaction {
	@inlinable
	package mutating func insert<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type,
		value: S.Value
	) throws(StoreError) where S.Schema == Schema {
		try checkOwner(S.owner)
		prepareMutation()
		undo?.append(DefaultSingletonUndo<S>(previous: state.get(singleton)))
		state.schema[keyPath: S.path] = value
		if tracksNotifications { changes[ObjectIdentifier(singleton)] = DefaultSingletonChanges<S>() }
	}

	/// Reset is a write even when the field already contains its default value.
	@inlinable
	package mutating func delete<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type
	) throws(StoreError) where S.Schema == Schema {
		try insert(singleton, value: S.defaultValue)
	}

	@discardableResult
	@inlinable
	package mutating func remove<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type
	) throws(StoreError) -> S.Value where S.Schema == Schema {
		let previous = state.get(singleton)
		try delete(singleton)
		return previous
	}

	@discardableResult
	@inlinable
	package mutating func update<S: DefaultSingletonDescriptor, R>(
		_ singleton: S.Type,
		_ body: (inout S.Value) throws(StoreError) -> R
	) throws(StoreError) -> R where S.Value: Equatable, S.Schema == Schema {
		try checkOwner(S.owner)
		var value = state.get(singleton)
		let old = value
		let result: R
		do {
			result = try body(&value)
		} catch {
			operationFailed = true
			throw error
		}
		prepareMutation()
		undo?.append(DefaultSingletonUndo<S>(previous: old))
		state.schema[keyPath: S.path] = value
		if tracksNotifications, value != old {
			changes[ObjectIdentifier(singleton)] = DefaultSingletonChanges<S>()
		}
		return result
	}
}

extension StoreDatabase {
	@inlinable
	mutating func insert<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type,
		owner: String,
		value: S.Value
	) throws(StoreError) where S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.insert(singleton, value: value)
			try txn.commit()
		}
	}

	@inlinable
	mutating func delete<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type,
		owner: String
	) throws(StoreError) where S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.delete(singleton)
			try txn.commit()
		}
	}

	@discardableResult
	@inlinable
	mutating func remove<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type,
		owner: String
	) throws(StoreError) -> S.Value where S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let previous = try txn.remove(singleton)
			try txn.commit()
			return previous
		}
	}

	@discardableResult
	@inlinable
	mutating func update<S: DefaultSingletonDescriptor, R>(
		_ singleton: S.Type,
		owner: String,
		_ body: (inout S.Value) throws(StoreError) -> R
	) throws(StoreError) -> R where S.Value: Equatable, S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let result = try txn.update(singleton, body)
			try txn.commit()
			return result
		}
	}

	@inlinable
	mutating func subscribe<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type,
		subscriber: Subscriber,
		notifyCurrent: Bool = false
	) throws(StoreError) -> Subscription where S.Schema == Schema {
		let subscription = try subscriptions.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(singleton))
		)
		if notifyCurrent {
			pendingNotifications.append([
				subscription: [.singleton(singleton, .upsert(S.includesNotificationValue ? read.get(singleton) : nil))]
			])
		}
		return subscription
	}
}

extension KVStore {
	@inlinable
	package func subscribe<S: DefaultSingletonDescriptor>(
		_ singleton: S.Type,
		subscriber: Subscriber,
		notifyCurrent: Bool = false
	) throws(StoreError) -> Subscription where S.Schema == Schema {
		let subscription = try database.subscribe(singleton, subscriber: subscriber, notifyCurrent: notifyCurrent)
		enqueueNotifications()
		return subscription
	}
}
