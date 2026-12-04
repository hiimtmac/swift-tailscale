// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Synchronous state owned exclusively by KVStore's actor.
/// Separate from the actor so the same state transitions can be tested without scheduling.
@usableFromInline
package struct StoreDatabase<Schema: StoreSchema> {
	@usableFromInline var hasCommitted = false

	@inlinable
	package var read: StoreSnapshot<Schema> { state }

	@usableFromInline
	var state = StoreSnapshot<Schema>()
	@usableFromInline
	var subscriptions: StoreSubscriptions
	@usableFromInline
	var pendingNotifications: [NotificationBatch] = []

	@inlinable
	package init(notificationsEnabled: Bool = false) {
		subscriptions = StoreSubscriptions(enabled: notificationsEnabled)
	}

	@inlinable
	package mutating func transaction<R>(
		owner: String,
		rollback: StoreRollbackPolicy = .adaptive,
		_ body: (inout StoreTransaction<Schema>) throws(StoreError) -> R
	) throws(StoreError) -> R {
		// A new database builds with snapshot rollback. Existing unsubscribed state
		// moves into the transaction, so small edits do not copy entire dictionaries.
		if rollback == .adaptive, hasCommitted, !subscriptions.enabled || subscriptions.filters.isEmpty {
			return try transactionWithUndo(owner: owner, body)
		}
		return try transactionWithSnapshot(owner: owner, body)
	}

	@inlinable
	mutating func transactionWithUndo<R>(
		owner: String,
		_ body: (inout StoreTransaction<Schema>) throws(StoreError) -> R
	) throws(StoreError) -> R {
		var starting = StoreSnapshot<Schema>()
		swap(&starting, &state)
		var transaction = StoreTransaction<Schema>(
			snapshot: consume starting,
			owner: owner,
			tracksNotifications: false,
			usesUndo: true
		)
		do {
			let result = try body(&transaction)
			let rollback = !transaction.committed
			state = transaction.finish(rollback: rollback)
			return result
		} catch {
			state = transaction.finish(rollback: true)
			throw error
		}
	}

	@inlinable
	mutating func transactionWithSnapshot<R>(
		owner: String,
		_ body: (inout StoreTransaction<Schema>) throws(StoreError) -> R
	) throws(StoreError) -> R {
		// Subscriptions cannot change during the synchronous transaction callback.
		var transaction = StoreTransaction<Schema>(
			snapshot: state,
			owner: owner,
			tracksNotifications: subscriptions.enabled && !subscriptions.filters.isEmpty
		)
		let result = try body(&transaction)
		if transaction.committed {
			hasCommitted = true
			var batch: NotificationBatch = [:]
			for change in transaction.changes.values {
				let events = subscriptions.collect(collection: change.collection) { key in
					change.notifications(before: state, after: transaction.read, key: key)
				}
				for (subscription, notifications) in events {
					batch[subscription, default: []].append(contentsOf: notifications)
				}
			}
			state = transaction.read
			if !batch.isEmpty { pendingNotifications.append(batch) }
		}
		return result
	}

	@inlinable
	mutating func insert<S: SingletonDescriptor>(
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
	mutating func insert<T: TableDescriptor>(
		_ table: T.Type,
		owner: String,
		key: T.Key,
		value: T.Value
	) throws(StoreError) where T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.insert(table, key: key, value: value)
			try txn.commit()
		}
	}
}
