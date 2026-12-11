// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension StoreDatabase {
	@inlinable
	mutating func delete<S: SingletonDescriptor>(
		_ type: S.Type,
		owner: String
	) throws(StoreError) where S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.delete(type)
			try txn.commit()
		}
	}

	@discardableResult
	@inlinable
	mutating func update<S: SingletonDescriptor, R>(
		_ type: S.Type,
		owner: String,
		_ body: (inout S.Value) throws(StoreError) -> R
	) throws(StoreError) -> R? where S.Value: Equatable, S.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let result = try txn.update(type, body)
			try txn.commit()
			return result
		}
	}

	@inlinable
	mutating func delete<T: TableDescriptor>(
		_ type: T.Type,
		owner: String,
		key: T.Key
	) throws(StoreError) where T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.delete(type, key: key)
			try txn.commit()
		}
	}

	@discardableResult
	@inlinable
	mutating func update<T: TableDescriptor, R>(
		_ type: T.Type,
		owner: String,
		key: T.Key,
		_ body: (inout T.Value) throws(StoreError) -> R
	) throws(StoreError) -> R? where T.Value: Equatable, T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let result = try txn.update(type, key: key, body)
			try txn.commit()
			return result
		}
	}

	@inlinable
	mutating func clear<T: TableDescriptor>(
		_ type: T.Type,
		owner: String
	) throws(StoreError) where T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.clear(type)
			try txn.commit()
		}
	}

	@discardableResult
	@inlinable
	mutating func updateEach<T: TableDescriptor>(
		_ type: T.Type,
		owner: String,
		_ body: (T.Key, inout T.Value) throws(StoreError) -> Bool
	) throws(StoreError) -> Int where T.Value: Equatable, T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			let result = try txn.updateEach(type, body)
			try txn.commit()
			return result
		}
	}
}
