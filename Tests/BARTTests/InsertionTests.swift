// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_bart/src/iptrie/mod.rs and util.rs.

import BART
import Bits
import Compatibility
import Testing

@Suite("ts_bart::iptrie::test")
struct InsertionTests {
	@Test("bart_insert_delete_examples — insertion, replacement and shape")
	func insertionExamples() {
		// Same inputs and (prefix, leaf, fringe) counts as upstream. Runtime text
		// keeps the compiler workload small. The deletion half is active in RemovalTests.
		let rows = insertionShapeCases
		for row in rows.split(separator: "\n") {
			let parts = row.split(separator: "|", omittingEmptySubsequences: false)
			let counts = parts[0].split(separator: " ").map { Int($0)! }
			var table = SimpleTable<Int>()
			for text in parts[1].split(separator: " ") {
				let prefix = IPPrefix.pfx(String(text))
				#expect(table.insert(prefix, 0) == nil)
				#expect(table.insert(prefix, 0) == 0)
				#expect(table.lookupPrefixExact(prefix) == 0)
			}
			let actual = shape(table.root)
			#expect(actual == counts, "\(row)")
			#expect(table.count == counts.reduce(0, +))
		}
	}

	// Test-only recursive fold, not a production table-iteration API.
	private func shape(_ node: borrowing Node<Int>) -> [Int] {
		var result = [node.prefixes.count, 0, 0]
		node.children.forEachEntry { _, child in
			switch child {
			case .path(let box):
				let nested = shape(box.value)
				for i in 0..<3 { result[i] += nested[i] }
			case .leaf: result[1] += 1
			case .fringe: result[2] += 1
			}
		}
		return result
	}
}

@Suite("ts_bart::iptrie::util::test")
struct StrideTests {
	@Test("bart_examples_stride_count_and_overflow")
	func strideCount() {
		let rows = strideCountCases
		for row in rows.split(separator: "\n") {
			let parts = row.split(separator: " ")
			let prefix = IPPrefix.pfx(String(parts[0]))
			#expect(prefix.fullStrides == Int(parts[1])!)
			#expect(prefix.overflowBits == UInt8(parts[2])!)
		}
	}

	@Test("bart_examples_test_is_fringe")
	func fringe() {
		let rows = fringeCases
		for row in rows.split(separator: "\n") {
			let parts = row.split(separator: " ")
			#expect(IPPrefix.pfx(String(parts[0])).isFringe(at: Int(parts[1])!) == (parts[2] == "1"))
		}
	}
}
