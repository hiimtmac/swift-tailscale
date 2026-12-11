// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Bits
import Compatibility

// Shared slot ownership for capability/protocol/port indexes. Dictionary stores
// only copyable keys and integers; noncopyable payloads live in UniqueArray.

struct IndexedStorage<Key: Hashable, Value: ~Copyable>: ~Copyable {
	private(set) var ids: [Key: Int] = [:]
	private(set) var slots = UniqueArray<Value?>()
	private(set) var freelist = RuleBitset()
	var count: Int { ids.count }

	@discardableResult
	mutating func insert(
		_ key: Key,
		_ value: consuming Value
	) -> Int {
		if let id = ids[key] {
			slots[id] = .some(consume value)
			return id
		}
		let id: Int
		if let free = freelist.firstSet {
			id = free
			freelist.clear(free)
			slots[id] = .some(consume value)
		} else {
			id = slots.count
			slots.append(value)
		}
		ids[key] = id
		return id
	}

	mutating func remove(_ key: Key) {
		guard let id = ids.removeValue(forKey: key) else { return }
		slots[id] = nil
		freelist.set(id)
		while !slots.isEmpty, slots[slots.count - 1] == nil { slots.removeLast() }
		freelist.zeroFrom(slots.count)
	}

	mutating func clear() {
		ids.removeAll()
		slots.removeAll()
		freelist.clearAll()
	}

	// This installed Swift 6.4 stdlib has no Optional.ref/mutableRef/put APIs.
	// Checked force-unwrapping borrows the occupied slot directly; the inout
	// accessor mutates it without consuming/reconstructing its payload.
	func withValue<R: ~Copyable>(
		_ key: Key,
		_ body: (borrowing Value) -> R
	) -> R? {
		guard let id = ids[key] else { return nil }
		return body(slots[id]!)
	}

	mutating func withMutableValue<R: ~Copyable>(
		_ key: Key,
		_ body: (inout Value) -> R
	) -> R? {
		guard let id = ids[key] else { return nil }
		return body(&slots[id]!)
	}
}

extension IndexedStorage: Sendable where Key: Sendable, Value: Sendable & ~Copyable {}

extension IndexedStorage where Value == RuleBitset {
	mutating func add(
		_ key: Key,
		rule: Int
	) {
		if withMutableValue(key, { $0.set(rule) }) != nil { return }
		var bits = RuleBitset()
		bits.set(rule)
		insert(key, bits)
	}

	mutating func subtract(
		_ key: Key,
		rule: Int
	) {
		if withMutableValue(
			key,
			{
				$0.clear(rule)
				return $0.isEmpty
			}
		) == true {
			remove(key)
		}
	}
}
