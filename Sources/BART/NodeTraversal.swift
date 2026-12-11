// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Bits

// Only Apple needs it: there `UniqueBox` is the Compatibility substitute, whose
// members the inlinable code reaches. Elsewhere it is the standard library type.
#if APPLE_26_SUBSTITUTES
	public import Compatibility
#endif

extension Node where Value: ~Copyable {
	/// Visit local matching prefixes from most specific to least specific.
	@inlinable
	package func forEachMatchingPrefix<E: Error>(
		_ octet: UInt8,
		_ body: (BaseIndex, borrowing Value) throws(E) -> Void
	) throws(E) {
		// Shared paths often contain children but no local routes.
		guard !prefixes.isEmpty else { return }
		var index = BaseIndex(prefix7: octet).rawValue
		while index != 0 {
			let slot = prefixes.slot(at: index)
			if !slot.isEmpty { try body(BaseIndex(index), slot[0]) }
			index /= 2
		}
	}

	/// Borrow every route covering an address, longest prefix first.
	@inlinable
	package func forEachMatch<E: Error>(
		_ address: IPAddress,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) {
		try visitMatches(address, depth: 0, body)
	}

	@inlinable
	func visitMatches<E: Error>(
		_ address: IPAddress,
		depth: Int,
		_ body: (borrowing Value) throws(E) -> Void
	) throws(E) {
		guard depth < address.byteCount else { return }
		let octet = address[depth]
		let child = children.slot(at: octet)
		if !child.isEmpty {
			switch child[0] {
			case .path(let box): try box.value.visitMatches(address, depth: depth + 1, body)
			case .leaf(let prefix, let value):
				if prefix.contains(address) { try body(value) }
			case .fringe(let value): try body(value)
			}
		}
		try forEachMatchingPrefix(octet) { index, value throws(E) in try body(value) }
	}

	/// Depth-first, ascending child address order. The root is not a Child;
	/// use forEachDescendantNode(includeSelf: true) when it must also be visited.
	package func forEachDescendant<E: Error>(
		_ body: (Span<UInt8>, borrowing Child<Value>) throws(E) -> Void
	) throws(E) {
		var path = InlineArray<16, UInt8>(repeating: 0)
		try visitDescendants(path: &path, depth: 0, body)
	}

	private func visitDescendants<E: Error>(
		path: inout InlineArray<16, UInt8>,
		depth: Int,
		_ body: (Span<UInt8>, borrowing Child<Value>) throws(E) -> Void
	) throws(E) {
		try children.forEachEntry { octet, child throws(E) in
			precondition(depth < 16, "tree exceeds IP address width")
			path[depth] = octet
			try body(path.span.extracting(0..<depth + 1), child)
			switch child {
			case .path(let box): try box.value.visitDescendants(path: &path, depth: depth + 1, body)
			case .leaf: break
			case .fringe: break
			}
		}
	}

	package func forEachDescendantNode<E: Error>(
		includeSelf: Bool = false,
		_ body: (Span<UInt8>, borrowing Node<Value>) throws(E) -> Void
	) throws(E) {
		if includeSelf { try body(Span(), self) }
		try forEachDescendant { path, child throws(E) in
			switch child {
			case .path(let box): try body(path, box.value)
			case .leaf: break
			case .fringe: break
			}
		}
	}
}
