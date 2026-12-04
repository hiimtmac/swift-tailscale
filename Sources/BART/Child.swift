// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Bits
public import Compatibility

@usableFromInline
package enum Child<Value: ~Copyable>: ~Copyable {
	case path(UniqueBox<Node<Value>>)
	case leaf(IPPrefix, Value)
	case fringe(Value)

	/// Moving an enum payload out and restoring the case gives exclusive access
	/// without cloning or reallocating its box. No optional payload is rebuilt.
	@inlinable
	mutating func insert(
		_ prefix: IPPrefix,
		_ value: consuming Value,
		depth: Int
	) -> Value? {
		switch consume self {
		case .path(var box):
			let previous = box.value.insert(prefix, value, depth: depth + 1)
			self = .path(box)
			return previous
		case .leaf(let oldPrefix, let oldValue):
			if prefix == oldPrefix {
				self = .leaf(prefix, value)
				return oldValue
			}
			var node = Node<Value>()
			node.insert(oldPrefix, oldValue, depth: depth + 1)
			let previous = node.insert(prefix, value, depth: depth + 1)
			self = .path(UniqueBox(node))
			return previous
		case .fringe(let oldValue):
			if prefix.isFringe(at: depth) {
				self = .fringe(value)
				return oldValue
			}
			var node = Node<Value>()
			node.prefixes.insert(1, oldValue)
			let previous = node.insert(prefix, value, depth: depth + 1)
			self = .path(UniqueBox(node))
			return previous
		}
	}
}

extension Child: Sendable where Value: Sendable & ~Copyable {}
