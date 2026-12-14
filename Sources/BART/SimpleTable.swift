// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Compatibility

/// A single tree. Like Rust SimpleTable, short IPv4 and IPv6 routes can alias.
/// Use Table for independent IPv4 and IPv6 routing.
@usableFromInline
package struct SimpleTable<Value: ~Copyable>: ~Copyable {
	@usableFromInline
	var node = Node<Value>()
	@usableFromInline
	var entryCount = 0
	// A separate backing field keeps package consumers read-only while serialized
	// mutation can update it without a restricted-setter compiler diagnostic.
	package var count: Int { entryCount }
	@inlinable
	package var root: Node<Value> { borrow { node } }

	package init() {}

	@discardableResult
	@inlinable
	package mutating func insert(
		_ prefix: IPPrefix,
		_ value: consuming Value
	) -> Value? {
		let previous = node.insert(prefix.truncated, value)
		switch previous {
		case .none: entryCount += 1
		case .some: break
		}
		return previous
	}

	@discardableResult
	@inlinable
	package mutating func remove(_ prefix: IPPrefix) -> Value? {
		modify(prefix) { _ in .remove }
	}

	/// The optional mutable reference exists only for this callback. Returning
	/// noop retains any in-place edits; insert/remove return the previous owner.
	@discardableResult
	@inlinable
	package mutating func modify(
		_ prefix: IPPrefix,
		_ body: (consuming MutableRef<Value>?) -> RouteModification<Value>
	) -> Value? {
		var compress = false
		var operation = 0
		let previous = node.modify(prefix.truncated, compress: &compress) { entry in
			let action = body(entry)
			switch action {
			case .insert: operation = 1
			case .remove: operation = -1
			case .noop: break
			}
			return action
		}
		// A mixed-family leaf miss can expand into an aliased prefix/fringe slot.
		// Count the actual insertion result, as Rust does, rather than the callback's view.
		switch previous {
		case .none: if operation == 1 { entryCount += 1 }
		case .some: if operation == -1 { entryCount -= 1 }
		}
		return previous
	}

	package mutating func clear() {
		node = Node()
		entryCount = 0
	}

	@inlinable
	package func forEachMatch<E: Error>(
		_ address: IPAddress,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) {
		try node.forEachMatch(address, body)
	}

	package func contains(_ address: IPAddress) -> Bool {
		node.contains(address)
	}

	@inlinable
	package func withLookup<R, E: Error>(
		_ address: IPAddress,
		_ body: (borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		try node.withLookup(address, body)
	}

	@inlinable
	package func withPrefixExact<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		try node.withExact(prefix, body)
	}

	package func withPrefixLPM<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (IPPrefix, borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		try node.withPrefixLPM(prefix.truncated, body)
	}

	/// The longest stored prefix that contains `prefix`. Unlike ``withPrefixLPM(_:_:)``
	/// it never returns a non-covering leaf (BART reference quirk P1).
	package func withCoveringPrefix<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (IPPrefix, borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		try node.withPrefixLPM(prefix.truncated, covering: true, body)
	}
}

extension SimpleTable where Value: Copyable {
	@inlinable
	package func lookup(_ address: IPAddress) -> Value? {
		withLookup(address) { $0 }
	}

	@inlinable
	package func lookupPrefixExact(_ prefix: IPPrefix) -> Value? {
		withPrefixExact(prefix) { $0 }
	}

	package func lookupPrefix(_ prefix: IPPrefix) -> Value? {
		withPrefixLPM(prefix) { _, value in value }
	}

	package func lookupPrefixLPM(_ prefix: IPPrefix) -> (prefix: IPPrefix, value: Value)? {
		withPrefixLPM(prefix) { ($0, $1) }
	}

	package func lookupCoveringPrefix(_ prefix: IPPrefix) -> (prefix: IPPrefix, value: Value)? {
		withCoveringPrefix(prefix) { ($0, $1) }
	}
}

extension SimpleTable: Sendable where Value: Sendable & ~Copyable {}
