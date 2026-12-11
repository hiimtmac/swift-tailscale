// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package struct Subscriber: Hashable, Sendable {
	@inlinable
	init(rawValue: UInt64) {
		self.rawValue = rawValue
	}

	@usableFromInline
	let rawValue: UInt64
}

@usableFromInline
package struct Subscription: Hashable, Sendable {
	@inlinable
	init(
		rawValue: UInt64,
		subscriber: Subscriber
	) {
		self.rawValue = rawValue
		self.subscriber = subscriber
	}

	@usableFromInline
	let rawValue: UInt64
	@usableFromInline
	package let subscriber: Subscriber
}

@usableFromInline
package enum SingletonEvent<Value: Sendable>: Sendable {
	/// A nil payload means the schema opted out of copying notification values.
	case upsert(Value?)
	case remove
}

@usableFromInline
package enum TableEvent<Key: Hashable & Sendable, Value: Sendable>: Sendable {
	case tableClear
	case tableUpsert([Key])
	case tableRemove([Key])
	case keyUpsert(Key, Value?)
	case keyRemove(Key)
}

extension SingletonEvent: Equatable where Value: Equatable {}
extension TableEvent: Equatable where Value: Equatable {}

/// A typed payload can only be recovered with its original descriptor.
@usableFromInline
package struct StoreNotification: Sendable {
	@inlinable
	init(
		collection: ObjectIdentifier,
		payload: any Sendable
	) {
		self.collection = collection
		self.payload = payload
	}

	@usableFromInline
	let collection: ObjectIdentifier
	@usableFromInline
	let payload: any Sendable

	@inlinable
	package func singleton<S: SingletonIdentity>(_ type: S.Type) -> SingletonEvent<S.Value>? {
		guard collection == ObjectIdentifier(type) else { return nil }
		return payload as? SingletonEvent<S.Value>
	}

	@inlinable
	package func table<T: TableDescriptor>(_ type: T.Type) -> TableEvent<T.Key, T.Value>? {
		guard collection == ObjectIdentifier(type) else { return nil }
		return payload as? TableEvent<T.Key, T.Value>
	}

	@inlinable
	static func singleton<S: SingletonIdentity>(
		_ type: S.Type,
		_ event: SingletonEvent<S.Value>
	) -> Self {
		Self(collection: ObjectIdentifier(type), payload: event)
	}

	@inlinable
	static func table<T: TableDescriptor>(
		_ type: T.Type,
		_ event: TableEvent<T.Key, T.Value>
	) -> Self {
		Self(collection: ObjectIdentifier(type), payload: event)
	}
}

@usableFromInline
package typealias NotificationBatch = [Subscription: [StoreNotification]]

@usableFromInline
struct SubscriptionFilter: Sendable {
	@inlinable
	init(
		collection: ObjectIdentifier? = nil,
		key: any Sendable? = nil
	) {
		self.collection = collection
		self.key = key
	}

	@usableFromInline
	var collection: ObjectIdentifier?
	@usableFromInline
	var key: any Sendable?
}
