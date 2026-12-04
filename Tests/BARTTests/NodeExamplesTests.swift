// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_bart/src/node/stride_ops/{mod,prefix}.rs.
// Swift uses mutation instead of Rust's builder sugar.

import BART
import Bits
import Compatibility
import Testing

@Suite("ts_bart::node::stride_ops")
struct NodeExamplesTests {
	@Test("prefix::PrefixOpsExt::supersets_prefix")
	func supersets() {
		let index = BaseIndex(octet: 0, prefixLength: 2)
		var node = Node<Int>()
		node.prefixes.insert(index.rawValue, 32)
		#expect(node.prefixes.intersects(index.matchingPrefixes) == true)
		#expect(node.prefixes.intersects(index.parent!.matchingPrefixes) == false)
		let children = index.children!
		#expect(node.prefixes.intersects(children.lower.matchingPrefixes) == true)
		#expect(node.prefixes.intersects(children.upper.matchingPrefixes) == true)
	}

	@Test("prefix::PrefixOpsExt::with_prefix")
	func prefix() {
		let index = BaseIndex(octet: 1, prefixLength: 1)
		var node = Node<Int>()
		node.prefixes.insert(index.rawValue, 12)
		#expect(node.prefixes.get(index.rawValue) == 12)
	}

	@Test("StrideOpsExt::with_child")
	func child() {
		var inner = Node<Int>()
		inner.children.insert(1, .fringe(123))
		var node = Node<Int>()
		node.children.insert(0, .path(UniqueBox(inner)))
		#expect(node.children.count == 1)
	}

	@Test("prefix::PrefixOpsExt::matching_prefixes")
	func matchingPrefixes() {
		var node = Node<Int>()
		let zero = BaseIndex(octet: 0, prefixLength: 0)
		let half = BaseIndex(octet: 128, prefixLength: 1)
		node.prefixes.insert(zero.rawValue, 123)
		node.prefixes.insert(half.rawValue, 456)
		var indices: [BaseIndex] = []
		var values: [Int] = []
		node.forEachMatchingPrefix(1) {
			indices.append($0)
			values.append($1)
		}
		#expect(indices == [zero])
		#expect(values == [123])
		indices = []
		values = []
		node.forEachMatchingPrefix(200) {
			indices.append($0)
			values.append($1)
		}
		#expect(indices == [half, zero])
		#expect(values == [456, 123])
	}
}
