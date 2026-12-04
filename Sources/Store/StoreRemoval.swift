// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension StoreTransaction {
	/// Returns an owned copy of the previous value. Use delete when it is not needed.
	@discardableResult
	@inlinable
	package mutating func remove<S: SingletonDescriptor>(
		_ singleton: S.Type
	) throws(StoreError) -> S.Value? where S.Schema == Schema {
		let previous = state.get(singleton)
		try delete(singleton)
		return previous
	}

	@discardableResult
	@inlinable
	package mutating func remove<T: TableDescriptor>(
		_ table: T.Type,
		key: T.Key
	) throws(StoreError) -> T.Value? where T.Schema == Schema {
		let previous = state.get(table, key: key)
		try delete(table, key: key)
		return previous
	}
}

extension StoreDatabase {
	@discardableResult
	@inlinable
	mutating func remove<S: SingletonDescriptor>(
		_ singleton: S.Type,
		owner: String
	) throws(StoreError) -> S.Value? where S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let previous = try txn.remove(singleton)
			try txn.commit()
			return previous
		}
	}

	@discardableResult
	@inlinable
	mutating func remove<T: TableDescriptor>(
		_ table: T.Type,
		owner: String,
		key: T.Key
	) throws(StoreError) -> T.Value? where T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let previous = try txn.remove(table, key: key)
			try txn.commit()
			return previous
		}
	}
}
