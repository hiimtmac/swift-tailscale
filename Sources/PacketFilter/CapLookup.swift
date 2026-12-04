// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Bits
import Compatibility

struct CapLookup: ~Copyable, Sendable {
	var storage = IndexedStorage<FilterString, RuleBitset>()
	var count: Int { storage.count }
	var slotCount: Int { storage.slots.count }
	var freelist: RuleBitset { borrow { storage.freelist } }

	mutating func insert(
		_ name: String,
		rule: Int
	) {
		storage.add(FilterString(name), rule: rule)
	}

	mutating func remove(
		_ rule: Int,
		cap: String
	) {
		storage.subtract(FilterString(cap), rule: rule)
	}

	mutating func clear() {
		storage.clear()
	}

	func lookup(_ caps: Span<String>) -> RuleBitset {
		var result = RuleBitset()
		#if APPLE_26_SUBSTITUTES
			for index in caps.indices {
				let cap = caps[index]
				storage.withValue(FilterString(cap)) { result.formUnion($0) }
			}
		#else
			for cap in caps { storage.withValue(FilterString(cap)) { result.formUnion($0) } }
		#endif
		return result
	}
}
