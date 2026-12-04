// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bart/src/node/mod.rs.

import BART
import Bits
import Compatibility
import Testing

@Suite("ts_bart::node::test")
struct NodeBitmapTests {
	@Test("bart_examples_prefix_crud")
	func prefixCRUD() {
		var prefixes = Array256<Int>()
		let index = BaseIndex(32)
		#expect(prefixes.insert(index.rawValue, 100) == nil)
		#expect(prefixes.count == 1)
		#expect(prefixes.insert(index.rawValue, 111) == 100)
		#expect(prefixes.count == 1)
		let top = prefixes.intersectionTop(index.matchingPrefixes)
		#expect(top.flatMap { prefixes.get($0) } == 111)
		#expect(prefixes.remove(index.rawValue) == 111)
		#expect(prefixes.count == 0)
		#expect(prefixes.intersectionTop(index.matchingPrefixes) == nil)
		#expect(prefixes.remove(index.rawValue) == nil)
	}

	@Test("bart_examples_contains")
	func contains() {
		let occupied = Bitset256(bits: [32].span)
		for raw: UInt8 in [32, 64, 65, 128, 129, 130, 131] {
			#expect(occupied.intersects(BaseIndex(raw).matchingPrefixes))
		}
		for raw: UInt8 in [1, 16, 33, 63, 127, 132, 255] {
			#expect(!occupied.intersects(BaseIndex(raw).matchingPrefixes))
		}
	}

	@Test("bart_examples_lookup")
	func lookup() {
		var prefixes = Array256<Int>()
		prefixes.insert(32, 1)
		prefixes.insert(64, 2)
		let top = prefixes.intersectionTop(BaseIndex(128).matchingPrefixes)
		#expect(top == 64)
		#expect(top.flatMap { prefixes.get($0) } == 2)
		#expect(prefixes.intersectionTop(BaseIndex(127).matchingPrefixes) == nil)
	}

	@Test("bart_examples_children_crud")
	func childrenCRUD() {
		var child = Node<Int>()
		child.prefixes.insert(1, 10)
		var node = Node<Int>()
		let previous = node.children.insert(10, .path(UniqueBox(child)))
		switch previous {
		case .none: break
		case .some: Issue.record("expected an empty child slot")
		}
		#expect(node.children.count == 1)
		let covers = node.children.withValue(at: 10) { child in
			switch child {
			case .path(let inner): return inner.value.prefixes.intersects(BaseIndex(1).matchingPrefixes)
			default: return false
			}
		}
		#expect(covers == true)
		switch node.children.remove(10) {
		case .some: break
		case .none: Issue.record("missing child")
		}
		#expect(node.children.count == 0)
		switch node.children.remove(10) {
		case .none: break
		case .some: Issue.record("removed child twice")
		}
	}
}
