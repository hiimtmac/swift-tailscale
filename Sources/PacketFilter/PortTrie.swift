// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Bits
package import Compatibility

/// Two byte-sized prefix layers plus exact-port slots, like the Rust trie.
package struct PortTrie<Value: ~Copyable>: ~Copyable {
	private var prefixes = Array256<Value>()
	private var children = Array256<Array256<Value>>()
	private var singletons = IndexedStorage<UInt16, Value>()

	package init() {}

	package mutating func modify(
		_ ports: PortRange,
		_ body: (consuming MutableRef<Value>?) -> RouteModification<Value>
	) {
		for prefix in PortPrefixes(ports) {
			let hi = UInt8(prefix.start >> 8)
			let lo = UInt8(truncatingIfNeeded: prefix.start)
			switch prefix.length {
			case 16:
				#if APPLE_26_SUBSTITUTES
					let action =
						singletons.withMutableValue(prefix.start) { value in
							MutableRef<Value>.withValue(&value) { body($0) }
						} ?? body(nil)
				#else
					let action = singletons.withMutableValue(prefix.start) { body(MutableRef(&$0)) } ?? body(nil)
				#endif
				switch consume action {
				case .insert(let value): singletons.insert(prefix.start, value)
				case .remove: singletons.remove(prefix.start)
				case .noop: break
				}
			case 0..<8:
				Self.modifySlot(&prefixes, BaseIndex(octet: hi, prefixLength: prefix.length).rawValue, body)
			default:
				let index = BaseIndex(octet: lo, prefixLength: prefix.length - 8).rawValue
				if children.test(hi) {
					children.withMutableValue(at: hi) { Self.modifySlot(&$0, index, body) }
				} else {
					var child = Array256<Value>()
					Self.modifySlot(&child, index, body)
					if !child.isEmpty { children.insert(hi, child) }
				}
			}
		}
	}

	private static func modifySlot(
		_ slots: inout Array256<Value>,
		_ index: UInt8,
		_ body: (consuming MutableRef<Value>?) -> RouteModification<Value>
	) {
		#if APPLE_26_SUBSTITUTES
			// Borrow the stored value in place rather than moving it through withValue.
			let action: RouteModification<Value> =
				slots.test(index) ? MutableRef<Value>.withSpan(slots.mutableSlot(at: index)) { body($0) } : body(nil)
		#else
			let action = slots.withMutableValue(at: index) { body(MutableRef(&$0)) } ?? body(nil)
		#endif
		switch consume action {
		case .insert(let value): slots.insert(index, value)
		case .remove: slots.remove(index)
		case .noop: break
		}
	}

	package func forEachMatch<E: Error>(
		_ port: UInt16,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) {
		try Self.visit(prefixes, UInt8(port >> 8), body)
		let child = children.slot(at: UInt8(port >> 8))
		if !child.isEmpty { try Self.visit(child[0], UInt8(truncatingIfNeeded: port), body) }
		if let id = singletons.ids[port] { try body(singletons.slots[id]!) }
	}

	private static func visit<E: Error>(
		_ slots: borrowing Array256<Value>,
		_ byte: UInt8,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) {
		var matches = BaseIndex(prefix7: byte).matchingPrefixes
		matches.formIntersection(slots.bitset)
		let indices = matches.bits()
		#if APPLE_26_SUBSTITUTES
			var iterator = indices.makeBorrowingIterator()
			while let index = iterator.next() {
				let slot = slots.slot(at: UInt8(index))
				try body(slot[0])
			}
		#else
			for index in indices {
				let slot = slots.slot(at: UInt8(index))
				try body(slot[0])
			}
		#endif
	}

	/// Visit each stored binary segment once; order is unspecified, like Rust iter.
	package func forEachEntry<E: Error>(
		_ body: (PortRange, borrowing Value) throws(E) -> Void
	) throws(E) {
		for (port, id) in singletons.ids {
			try body(PortRange(first: port, last: port), singletons.slots[id]!)
		}
		try prefixes.forEachEntry { index, value throws(E) in
			let prefix = BaseIndex(index).prefix
			try body(PortPrefix(port: UInt16(prefix.octet) << 8, length: prefix.length).range, value)
		}
		try children.forEachEntry { hi, child throws(E) in
			try child.forEachEntry { index, value throws(E) in
				let prefix = BaseIndex(index).prefix
				try body(
					PortPrefix(port: UInt16(hi) << 8 | UInt16(prefix.octet), length: prefix.length + 8).range,
					value
				)
			}
		}
	}

	package mutating func clear() {
		prefixes.clear()
		children.clear()
		singletons.clear()
	}
}

extension PortTrie: Sendable where Value: Sendable & ~Copyable {}
