// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Bits
public import Compatibility

extension Node where Value: ~Copyable {
	/// Prefixes are already truncated by the table boundary. This recursive
	/// mutation visits the callback exactly once, unless a mixed-family path
	/// exhausts the address (the same exceptional case as Rust).
	@inlinable
	mutating func modify(
		_ prefix: IPPrefix,
		depth: Int = 0,
		compress: inout Bool,
		_ body: (consuming MutableRef<Value>?) -> RouteModification<Value>
	) -> Value? {
		guard depth < prefix.address.byteCount else { return nil }
		let octet = prefix.address[depth]
		if depth == prefix.fullStrides {
			let index = BaseIndex(octet: octet, prefixLength: prefix.overflowBits).rawValue
			let action: RouteModification<Value>
			if prefixes.test(index) {
				#if APPLE_26_SUBSTITUTES
					// Borrow the stored value in place rather than moving it through withValue.
					action = MutableRef<Value>.withSpan(prefixes.mutableSlot(at: index)) { body($0) }
				#else
					action = prefixes.withMutableValue(at: index) { value in body(MutableRef(&value)) }!
				#endif
			} else {
				action = body(nil)
			}
			switch consume action {
			case .insert(let value): return prefixes.insert(index, value)
			case .remove:
				compress = true
				return prefixes.remove(index)
			case .noop: return nil
			}
		}
		var removeChild = false
		do {
			var child = children.mutableSlot(at: octet)
			if !child.isEmpty {
				let previous = child[0].modify(
					prefix,
					depth: depth,
					compress: &compress,
					removeChild: &removeChild,
					body
				)
				if !removeChild { return previous }
			}
		}
		if removeChild {
			switch children.remove(octet)! {
			case .leaf(_, let value): return value
			case .fringe(let value): return value
			case .path: preconditionFailure("only immediate children are removed here")
			}
		}
		switch body(nil) {
		case .insert(let value): return insert(prefix, value, depth: depth)
		case .remove: return nil
		case .noop: return nil
		}
	}
}

extension Child where Value: ~Copyable {
	@inlinable
	mutating func modify(
		_ prefix: IPPrefix,
		depth: Int,
		compress: inout Bool,
		removeChild: inout Bool,
		_ body: (consuming MutableRef<Value>?) -> RouteModification<Value>
	) -> Value? {
		let action: RouteModification<Value>
		switch consume self {
		case .path(var box):
			let previous = box.value.modify(prefix, depth: depth + 1, compress: &compress, body)
			self = .path(box)
			if compress { compact(path: prefix.address, depth: depth) }
			return previous
		case .leaf(let stored, var value):
			#if APPLE_26_SUBSTITUTES
				action = stored == prefix ? MutableRef<Value>.withValue(&value) { body($0) } : body(nil)
			#else
				action = stored == prefix ? body(MutableRef(&value)) : body(nil)
			#endif
			self = .leaf(stored, value)
			if stored != prefix {
				if case .insert(let newValue) = consume action {
					return insert(prefix, newValue, depth: depth)
				}
				return nil
			}
		case .fringe(var value):
			#if APPLE_26_SUBSTITUTES
				action = prefix.isFringe(at: depth) ? MutableRef<Value>.withValue(&value) { body($0) } : body(nil)
			#else
				action = prefix.isFringe(at: depth) ? body(MutableRef(&value)) : body(nil)
			#endif
			self = .fringe(value)
			if !prefix.isFringe(at: depth) {
				if case .insert(let newValue) = consume action {
					return insert(prefix, newValue, depth: depth)
				}
				return nil
			}
		}
		switch consume action {
		case .insert(let value): return insert(prefix, value, depth: depth)
		case .remove:
			compress = true
			removeChild = true
			return nil
		case .noop: return nil
		}
	}

	/// Unwind a chain of single-route nodes into its surviving leaf/fringe.
	/// Each box and payload is moved, never cloned. Branching nodes stay intact.
	@inlinable
	mutating func compact(
		path: IPAddress,
		depth: Int
	) {
		guard case .path(var box) = consume self else {
			preconditionFailure("compression requires a path")
		}
		if box.value.children.isEmpty, box.value.prefixes.count == 1 {
			let bytes = path.zeroPaddedBytes
			let index = UInt8(box.value.prefixes.bitset.firstSet!)
			let prefix = IPPrefix.prefixFromPath(
				bytes.span,
				depth: depth + 1,
				ipv4: path.isIPv4,
				index: BaseIndex(index)
			)
			let value = box.value.prefixes.remove(index)!
			self = prefix.isFringe(at: depth) ? .fringe(value) : .leaf(prefix, value)
			return
		}
		if box.value.prefixes.isEmpty, box.value.children.count == 1 {
			let octet = UInt8(box.value.children.bitset.firstSet!)
			// Keep a branching subtree. A lower singleton has already been compacted.
			let isPath = box.value.children.withValue(at: octet) { child in
				switch child {
				case .path: return true
				case .leaf: return false
				case .fringe: return false
				}
			}!
			if !isPath {
				switch box.value.children.remove(octet)! {
				case .leaf(let prefix, let value): self = .leaf(prefix, value)
				case .fringe(let value):
					let bytes = path.zeroPaddedBytes
					let prefix = IPPrefix.fringePrefix(bytes.span, depth: depth + 1, ipv4: path.isIPv4, octet: octet)
					self = .leaf(prefix, value)
				case .path: preconditionFailure("checked immediate child")
				}
				return
			}
		}
		self = .path(box)
	}
}
