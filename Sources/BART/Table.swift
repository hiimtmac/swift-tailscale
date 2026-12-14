// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Compatibility

/// Independent IPv4 and IPv6 routing trees (Rust's SplitStackTable / Table).
/// Serialized mutation bodies let each consumer specialize its route payload
/// through Node and Array256; that cut measured mutation time by 48–92%.
@usableFromInline
package struct Table<Value: ~Copyable>: ~Copyable {
	@usableFromInline
	var table4 = SimpleTable<Value>()
	@usableFromInline
	var table6 = SimpleTable<Value>()

	package init() {}

	package var count: Int { count4 + count6 }
	package var count4: Int { table4.count }
	package var count6: Int { table6.count }

	@discardableResult
	@inlinable
	package mutating func insert(
		_ prefix: IPPrefix,
		_ value: consuming Value
	) -> Value? {
		if prefix.address.isIPv4 { return table4.insert(prefix, value) }
		return table6.insert(prefix, value)
	}

	@discardableResult
	@inlinable
	package mutating func remove(_ prefix: IPPrefix) -> Value? {
		if prefix.address.isIPv4 { return table4.remove(prefix) }
		return table6.remove(prefix)
	}

	@discardableResult
	@inlinable
	package mutating func modify(
		_ prefix: IPPrefix,
		_ body: (consuming MutableRef<Value>?) -> RouteModification<Value>
	) -> Value? {
		if prefix.address.isIPv4 { return table4.modify(prefix, body) }
		return table6.modify(prefix, body)
	}

	package mutating func clear() {
		table4.clear()
		table6.clear()
	}

	@inlinable
	package func forEachMatch<E: Error>(
		_ address: IPAddress,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) {
		if address.isIPv4 {
			try table4.forEachMatch(address, body)
		} else {
			try table6.forEachMatch(address, body)
		}
	}

	package func contains(_ address: IPAddress) -> Bool {
		address.isIPv4 ? table4.contains(address) : table6.contains(address)
	}

	@inlinable
	package func withLookup<R, E: Error>(
		_ address: IPAddress,
		_ body: (borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		if address.isIPv4 { return try table4.withLookup(address, body) }
		return try table6.withLookup(address, body)
	}

	@inlinable
	package func withPrefixExact<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		if prefix.address.isIPv4 { return try table4.withPrefixExact(prefix, body) }
		return try table6.withPrefixExact(prefix, body)
	}

	package func withPrefixLPM<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (IPPrefix, borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		if prefix.address.isIPv4 { return try table4.withPrefixLPM(prefix, body) }
		return try table6.withPrefixLPM(prefix, body)
	}

	/// The longest stored prefix that contains `prefix`, without the reference's
	/// non-covering leaf result (P1).
	package func withCoveringPrefix<R, E: Error>(
		_ prefix: IPPrefix,
		_ body: (IPPrefix, borrowing Value) throws(E) -> R
	) throws(E) -> R? {
		if prefix.address.isIPv4 { return try table4.withCoveringPrefix(prefix, body) }
		return try table6.withCoveringPrefix(prefix, body)
	}
}

extension Table where Value: Copyable {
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

extension Table: Sendable where Value: Sendable & ~Copyable {}
