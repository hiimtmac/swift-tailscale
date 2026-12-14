// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Bits

// Only Apple needs it: there `UniqueBox` is the Compatibility substitute, whose
// members the inlinable code reaches. Elsewhere it is the standard library type.
#if APPLE_26_SUBSTITUTES
	public import Compatibility
#endif

/// One eight-bit stride, with packed /0.../7 values and full-octet children.
@usableFromInline
package struct Node<Value: ~Copyable>: ~Copyable {
	@usableFromInline
	package var prefixes = Array256<Value>()
	@usableFromInline
	package var children = Array256<Child<Value>>()

	@usableFromInline
	package init() {}

	package var isEmpty: Bool { prefixes.isEmpty && children.isEmpty }

	@discardableResult
	@inlinable
	mutating func insert(
		_ prefix: IPPrefix,
		_ value: consuming Value,
		depth: Int = 0
	) -> Value? {
		// Like Rust's exhausted octet loop, including mixed-family SimpleTable use.
		guard depth < prefix.address.byteCount else { return nil }
		let octet = prefix.address[depth]
		if depth == prefix.fullStrides {
			return prefixes.insert(
				BaseIndex(octet: octet, prefixLength: prefix.overflowBits).rawValue,
				value
			)
		}
		do {
			var child = children.mutableSlot(at: octet)
			if !child.isEmpty { return child[0].insert(prefix, value, depth: depth) }
		}
		children.insert(octet, prefix.isFringe(at: depth) ? .fringe(value) : .leaf(prefix, value))
		return nil
	}

	func contains(
		_ address: IPAddress,
		depth: Int = 0
	) -> Bool {
		guard depth < address.byteCount else { return false }
		let octet = address[depth]
		if !prefixes.isEmpty, prefixes.intersects(BaseIndex(prefix7: octet).matchingPrefixes) { return true }
		let child = children.slot(at: octet)
		guard !child.isEmpty else { return false }
		switch child[0] {
		case .path(let box): return box.value.contains(address, depth: depth + 1)
		case .fringe: return true
		case .leaf(let prefix, _): return prefix.contains(address)
		}
	}

	@inlinable
	func withLookup<R, E: Error>(
		_ address: IPAddress,
		depth: Int = 0,
		_ body: (borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		var result: R?
		_ = try visitLookup(address, depth: depth) { (value: borrowing Value) throws(E) in
			result = try body(value)
		}
		return result
	}

	/// Search deeper routes first, then broader prefixes while unwinding. Only
	/// the boundary stores the callback result; recursive frames return a Bool.
	@inlinable
	func visitLookup<E: Error>(
		_ address: IPAddress,
		depth: Int,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) -> Bool {
		guard depth < address.byteCount else { return false }
		#if APPLE_26_SUBSTITUTES
			// The force-inlined Apple slot copies the occupancy bitmap first; an empty
			// node (an empty table's root) returns before paying for it.
			if children.isEmpty, prefixes.isEmpty { return false }
		#endif
		let octet = address[depth]
		let child = children.slot(at: octet)
		if !child.isEmpty {
			switch child[0] {
			case .path(let box):
				if try box.value.visitLookup(address, depth: depth + 1, body) { return true }
			case .fringe(let value):
				try body(value)
				return true
			case .leaf(let prefix, let value):
				if prefix.contains(address) {
					try body(value)
					return true
				}
			}
		}
		guard !prefixes.isEmpty else { return false }
		guard let index = prefixes.intersectionTop(BaseIndex(prefix7: octet).matchingPrefixes) else { return false }
		try body(prefixes.slot(at: index)[0])
		return true
	}

	@inlinable
	func withExact<R, E: Error>(
		_ prefix: IPPrefix,
		depth: Int = 0,
		_ body: (borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		// Rust reaches unreachable!() if mixed-family SimpleTable paths exhaust
		// the query's bytes. Split-stack Table cannot create that situation.
		precondition(depth < prefix.address.byteCount, "exact lookup exhausted address")
		let octet = prefix.address[depth]
		if depth == prefix.fullStrides {
			let index = BaseIndex(octet: octet, prefixLength: prefix.overflowBits)
			let value = prefixes.slot(at: index.rawValue)
			guard !value.isEmpty else { return nil }
			return try body(value[0])
		}
		let child = children.slot(at: octet)
		guard !child.isEmpty else { return nil }
		switch child[0] {
		case .path(let box): return try box.value.withExact(prefix, depth: depth + 1, body)
		case .leaf(let stored, let value): return stored == prefix ? try body(value) : nil
		case .fringe(let value): return prefix.isFringe(at: depth) ? try body(value) : nil
		}
	}

	/// `covering: false` reproduces the reference's leaf shadowing (P1);
	/// `covering: true` returns only a stored prefix that contains the query.
	func withPrefixLPM<R, E: Error>(
		_ query: IPPrefix,
		depth: Int = 0,
		covering: Bool = false,
		_ body: (IPPrefix, borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		guard depth < query.address.byteCount, depth <= query.fullStrides else { return nil }
		let octet = query.address[depth]
		let child = children.slot(at: octet)
		if !child.isEmpty {
			switch child[0] {
			case .path(let box):
				if let result = try box.value.withPrefixLPM(query, depth: depth + 1, covering: covering, body) {
					return result
				}
			case .leaf(let stored, let value):
				// tailscale-rs (v0.7.1) shadows the query with the leaf prefix and tests the leaf
				// against itself. Preserve it unless coverage is required; see BART's
				// pinned behavior in DocC. A non-covering leaf falls through to the
				// shorter prefixes stored at this depth.
				if !covering || stored.length <= query.length && stored.contains(query.address) {
					return try body(stored, value)
				}
			case .fringe(let value):
				let bits = UInt8((depth + 1) * 8)
				if bits <= query.length { return try body(IPPrefix(query.address, length: bits), value) }
			}
		}
		guard !prefixes.isEmpty else { return nil }
		let index = BaseIndex(
			octet: octet,
			prefixLength: depth == query.fullStrides ? query.overflowBits : 7
		)
		guard let top = prefixes.intersectionTop(index.matchingPrefixes) else { return nil }
		let matched = IPPrefix(query.address, length: BaseIndex(top).prefixBits(depth: depth))
		return try body(matched, prefixes.slot(at: top)[0])
	}
}

extension Node: Sendable where Value: Sendable & ~Copyable {}
