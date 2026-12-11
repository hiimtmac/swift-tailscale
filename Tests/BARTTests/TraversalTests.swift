// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_bart/src.

import BART
import Bits
import Compatibility
import Testing

@Suite("ts_bart")
struct TraversalTests {
	@Test("iptrie::lookup::test::lookup")
	func lookup() {
		var table = SimpleTable<Int>()
		table.insert(IPPrefix.pfx("0.0.0.0/0"), 2)
		var values: [Int] = []
		table.forEachMatch(IPAddress.ip("1.2.3.4")) { values.append($0) }
		#expect(values == [2])
		table.insert(IPPrefix.pfx("127.0.0.0/16"), 1)
		values = []
		table.forEachMatch(IPAddress.ip("127.0.1.2")) { values.append($0) }
		#expect(values == [1, 2])
	}

	@Test("iptrie::lookup::lookup_address_all")
	func lookupExample() {
		var node = Node<Int>()
		node.prefixes.insert(1, 3)
		node.prefixes.insert(BaseIndex(octet: 122, prefixLength: 7).rawValue, 2)
		var child = Node<Int>()
		child.prefixes.insert(BaseIndex(octet: 4, prefixLength: 6).rawValue, 1)
		node.children.insert(123, .path(UniqueBox(child)))
		var values: [Int] = []
		node.forEachMatch(IPAddress.ip("123.4.0.0")) { values.append($0) }
		#expect(values == [1, 2, 3])
	}

	@Test("node::descendants::test::zero")
	func zero() {
		let node = Node<Int>()
		#expect(paths(node) == [])
		#expect(nodePaths(node, includeSelf: false) == [])
		// Swift visits the root via the node visitor, without inventing an owned Child.
		#expect(nodePaths(node, includeSelf: true) == [[]])
	}

	@Test("node::descendants::test::single_level")
	func singleLevel() {
		var node = Node<Int>()
		for octet: UInt8 in [0, 1, 255] { node.children.insert(octet, .fringe(0)) }
		#expect(paths(node).count == 3)
		node.children.insert(3, .leaf(IPPrefix.pfx("0.0.0.0/0"), 0))
		#expect(paths(node) == [[0], [1], [3], [255]])
		#expect(nodePaths(node, includeSelf: false) == [])
		node.forEachDescendant { _, child in
			switch child {
			case .path: Issue.record("unexpected path")
			case .leaf: break
			case .fringe: break
			}
		}
	}

	@Test("node::descendants::test::multi_level")
	func multiLevel() {
		var node = Node<Int>()
		var two = Node<Int>()
		two.children.insert(12, .leaf(IPPrefix.pfx("0.0.0.0/0"), 0))
		two.children.insert(32, .fringe(0))
		var last = Node<Int>()
		last.children.insert(0, .fringe(0))
		last.children.insert(1, .fringe(0))
		last.children.insert(255, .path(UniqueBox(Node<Int>())))
		node.children.insert(0, .leaf(IPPrefix.pfx("0.0.0.0/0"), 0))
		node.children.insert(2, .path(UniqueBox(two)))
		node.children.insert(5, .leaf(IPPrefix.pfx("0.0.0.0/0"), 0))
		node.children.insert(255, .path(UniqueBox(last)))
		let expected: [[UInt8]] = [
			[0], [2], [2, 12], [2, 32], [5], [255], [255, 0], [255, 1], [255, 255],
		]
		#expect(paths(node) == expected)
		#expect(nodePaths(node, includeSelf: false) == [[2], [255], [255, 255]])
		#expect(nodePaths(node, includeSelf: true) == [[], [2], [255], [255, 255]])
	}

	private func paths(_ node: borrowing Node<Int>) -> [[UInt8]] {
		var result: [[UInt8]] = []
		node.forEachDescendant { path, _ in result.append(path.indices.map { path[$0] }) }
		return result
	}

	private func nodePaths(
		_ node: borrowing Node<Int>,
		includeSelf: Bool
	) -> [[UInt8]] {
		var result: [[UInt8]] = []
		node.forEachDescendantNode(includeSelf: includeSelf) { path, _ in
			result.append(path.indices.map { path[$0] })
		}
		return result
	}
}
