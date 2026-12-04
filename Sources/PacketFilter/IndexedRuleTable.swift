// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Compatibility

// Embedded IRGen cannot destroy recursive BART children containing RuleBitset.
// Keep payloads outside the tree; its recursively owned nodes contain only IDs.
// This type also compiles on the host so the same operations can be tested there.
struct IndexedRuleTable: ~Copyable, Sendable {
	private var index = Table<Int>()
	private var slots = UniqueArray<RuleBitset?>()
	private var freelist = RuleBitset()
	var count: Int { index.count }
	var slotCount: Int { slots.count }

	mutating func modify(
		_ prefix: IPPrefix,
		_ body: (consuming MutableRef<RuleBitset>?) -> RouteModification<RuleBitset>
	) {
		// BART normalizes insertion keys. Exact lookup must use that same key,
		// including when a caller supplies host bits in a compressed leaf prefix.
		let prefix = prefix.truncated
		let id = index.lookupPrefixExact(prefix)
		let action: RouteModification<RuleBitset>
		if let id {
			#if APPLE_26_SUBSTITUTES
				action = MutableRef<RuleBitset>.withValue(&slots[id]!) { body($0) }
			#else
				action = body(MutableRef(&slots[id]!))
			#endif
		} else {
			action = body(nil)
		}
		switch consume action {
		case .noop: break
		case .remove:
			if let id {
				index.remove(prefix)
				slots[id] = nil
				freelist.set(id)
				while !slots.isEmpty, slots[slots.count - 1] == nil { slots.removeLast() }
				freelist.zeroFrom(slots.count)
			}
		case .insert(let value):
			if let id {
				slots[id] = .some(consume value)
			} else if let id = freelist.firstSet {
				freelist.clear(id)
				slots[id] = .some(consume value)
				index.insert(prefix, id)
			} else {
				let id = slots.count
				slots.append(.some(consume value))
				index.insert(prefix, id)
			}
		}
	}

	func forEachMatch<E: Error>(
		_ address: IPAddress,
		_ body: (borrowing RuleBitset) throws(E) -> Void
	) throws(E) {
		try index.forEachMatch(address) { (id: Int) throws(E) in
			try body(slots[id]!)
		}
	}

	func withPrefixExact<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (borrowing RuleBitset) throws(E) -> R
	) throws(E) -> R? {
		try index.withPrefixExact(prefix) { (id: Int) throws(E) in
			try body(slots[id]!)
		}
	}

	mutating func clear() {
		index.clear()
		slots.removeAll()
		freelist.clearAll()
	}
}

#if hasFeature(Embedded)
	typealias RuleTable = IndexedRuleTable
#else
	typealias RuleTable = Table<RuleBitset>
#endif
