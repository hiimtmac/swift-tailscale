// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
protocol AnyStoreChanges<Schema> {
	associatedtype Schema: StoreSchema
	var collection: ObjectIdentifier { get }

	func notifications(
		before: StoreSnapshot<Schema>,
		after: StoreSnapshot<Schema>,
		key: any Sendable?
	) -> [StoreNotification]
}

@usableFromInline
struct SingletonChanges<S: SingletonDescriptor>: AnyStoreChanges {
	@inlinable
	init() {}
	@usableFromInline
	typealias Schema = S.Schema

	@inlinable
	var collection: ObjectIdentifier { ObjectIdentifier(S.self) }

	@inlinable
	func notifications(
		before: StoreSnapshot<Schema>,
		after: StoreSnapshot<Schema>,
		key: any Sendable?
	) -> [StoreNotification] {
		guard let value = after.get(S.self) else { return [.singleton(S.self, .remove)] }
		return [.singleton(S.self, .upsert(S.includesNotificationValue ? value : nil))]
	}
}

@usableFromInline
enum WatchedEvent<Value: Sendable>: Sendable {
	case upsert(Value?)
	case keyOnlyUpsert
	case remove
	case clear
}

@usableFromInline
struct TableChanges<T: TableDescriptor>: AnyStoreChanges {
	@inlinable
	init() {}
	@usableFromInline
	typealias Schema = T.Schema

	@inlinable
	var collection: ObjectIdentifier { ObjectIdentifier(T.self) }
	@usableFromInline
	var inserted: Set<T.Key> = []
	@usableFromInline
	var updated: Set<T.Key> = []
	@usableFromInline
	var valuesEqual: ((T.Value, T.Value) -> Bool)?
	@usableFromInline
	var removed: Set<T.Key> = []
	@usableFromInline
	var cleared = false
	// Rust's partial-delete path emits valued upserts even when the original table was empty.
	@usableFromInline
	var usedRemoveMask = false

	@inlinable
	func notifications(
		before: StoreSnapshot<Schema>,
		after: StoreSnapshot<Schema>,
		key: any Sendable?
	) -> [StoreNotification] {
		let old = before.table(T.self).rows
		let new = after.table(T.self).rows
		var events: [T.Key: WatchedEvent<T.Value>] = [:]
		if cleared {
			for key in old.keys where new[key] == nil { events[key] = .clear }
			for key in new.keys { events[key] = .keyOnlyUpsert }
		} else {
			for key in removed where old[key] != nil && new[key] == nil { events[key] = .remove }
			let changed = inserted.union(
				updated.filter { key in
					guard let value = new[key] else { return false }
					guard let previous = old[key] else { return true }
					return !valuesEqual!(previous, value)
				}
			)
			for key in changed {
				guard let value = new[key] else { continue }
				events[key] =
					old.isEmpty && !usedRemoveMask
					? .keyOnlyUpsert : .upsert(T.includesNotificationValue ? value : nil)
			}
		}
		return Self.process(events, key: key as? T.Key).map { .table(T.self, $0) }
	}

	@inlinable
	static func process(
		_ events: [T.Key: WatchedEvent<T.Value>],
		key filter: T.Key? = nil
	) -> [TableEvent<T.Key, T.Value>] {
		var clear = false
		var removes: [T.Key] = []
		var upserts: [(T.Key, T.Value?)] = []
		var keyOnly = false
		for (key, event) in events {
			if let filter, key != filter { continue }
			switch event {
			case .clear: clear = true
			case .remove: removes.append(key)
			case .keyOnlyUpsert:
				keyOnly = true
				upserts.append((key, nil))
			case .upsert(let value): upserts.append((key, value))
			}
		}
		var result: [TableEvent<T.Key, T.Value>] = []
		if clear { result.append(.tableClear) }
		if removes.count == 1 {
			result.append(.keyRemove(removes[0]))
		} else if !removes.isEmpty {
			result.append(.tableRemove(removes))
		}
		if upserts.count == 1, !keyOnly {
			result.append(.keyUpsert(upserts[0].0, upserts[0].1))
		} else if !upserts.isEmpty {
			result.append(.tableUpsert(upserts.map(\.0)))
		}
		return result
	}
}
