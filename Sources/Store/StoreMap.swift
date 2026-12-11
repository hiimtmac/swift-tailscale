// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import HashTreeCollections

/// Value-semantic storage for a table or index. Mutation of a copy must preserve the original.
/// Sendable is required by table/index descriptors so marker-protocol constraints
/// do not become conditional requirements of these ordinary map conformances.
/// Dictionary is the default; TreeDictionary is useful when large snapshots remain alive.
@usableFromInline
package protocol StoreMap<Key, Value>: Sequence where Element == (key: Key, value: Value) {
	associatedtype Key: Hashable
	associatedtype Value
	associatedtype Keys: Sequence where Keys.Element == Key

	init()
	var count: Int { get }
	var isEmpty: Bool { get }
	var keys: Keys { get }
	subscript(key: Key) -> Value? { get set }

	@discardableResult mutating func updateValue(
		_ value: Value,
		forKey key: Key
	) -> Value?

	@discardableResult mutating func removeValue(forKey key: Key) -> Value?

	func dictionary() -> [Key: Value]
}

extension Dictionary: StoreMap {
	@inlinable
	package func dictionary() -> [Key: Value] {
		self
	}
}

extension TreeDictionary: StoreMap {
	@inlinable
	package func dictionary() -> [Key: Value] {
		Dictionary(uniqueKeysWithValues: lazy.map { ($0.key, $0.value) })
	}
}
