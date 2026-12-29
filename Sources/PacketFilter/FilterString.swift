// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Rust string identity and ordering use UTF-8 bytes. Swift String's canonical
/// equivalence would merge distinct capability names and ruleset keys.
struct FilterString: Hashable, Comparable, Sendable {
	let value: String

	init(_ value: String) {
		self.value = value
	}

	static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		// Borrow contiguous bytes instead of advancing String UTF-8 indices.
		// Exact spelling remains significant.
		let leftUTF8 = ContiguousUTF8(lhs.value)
		let left = leftUTF8.utf8Span.span
		let rightUTF8 = ContiguousUTF8(rhs.value)
		let right = rightUTF8.utf8Span.span
		guard left.count == right.count else { return false }
		for index in left.indices where left[index] != right[index] { return false }
		return true
	}

	static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.value.utf8.lexicographicallyPrecedes(rhs.value.utf8)
	}

	func hash(into hasher: inout Hasher) {
		// Hash bounded words without normalization or a temporary byte array.
		let utf8 = ContiguousUTF8(value)
		let bytes = utf8.utf8Span.span
		hasher.combine(bytes.count)
		var offset = 0
		while bytes.count - offset >= 8 {
			hasher.combine(bytes.bytes.load(fromByteOffset: offset, as: UInt64.self))
			offset += 8
		}
		var tail: UInt64 = 0
		for index in offset..<bytes.count { tail = (tail << 8) | UInt64(bytes[index]) }
		hasher.combine(tail)
	}
}
