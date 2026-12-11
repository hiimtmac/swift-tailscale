// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_bart/src.

import BART
import Compatibility
import Testing

@Suite("ts_bart")
struct ModificationTests {
	@Test("table::simple::test::size_tracking")
	func sizeTracking() {
		var table = SimpleTable<Int>()
		let prefix = IPPrefix(IPAddress.ip("1.2.3.4"), length: 8)
		table.insert(prefix, 32)
		#expect(table.count == 1)
		table.remove(prefix)
		#expect(table.count == 0)
		for _ in 0..<2 {
			table.modify(prefix) { _ in .insert(33) }
			#expect(table.count == 1)
		}
		table.modify(prefix) { _ in .noop }
		#expect(table.count == 1)
		for _ in 0..<2 {
			table.modify(prefix) { _ in .remove }
			#expect(table.count == 0)
		}
		table.modify(prefix) { _ in .noop }
		#expect(table.count == 0)
	}

	@Test("table::RoutingTableExt::modify")
	func example() {
		var table = SimpleTable<Int>()
		let result = table.modify(IPPrefix.pfx("0.0.0.0/0")) { entry in
			switch consume entry {
			case .none: break
			case .some: Issue.record("unexpected route")
			}
			return .insert(4)
		}
		#expect(result == nil)
		#expect(table.lookup(IPAddress.ip("1.2.3.4")) == 4)
	}

	@Test("iptrie::modify::test::basic")
	func basic() {
		var table = SimpleTable<Int>()
		insert(&table, "0.0.0.0/0", 3, [1, 0, 0])
		insert(&table, "0.0.0.0/1", 4, [2, 0, 0])
		insert(&table, "0.0.0.0/8", 5, [2, 0, 1])
		insert(&table, "1.0.32.0/23", 6, [2, 1, 1])
		insert(&table, "2.0.0.0/8", 7, [2, 1, 2])
		table.modify(IPPrefix.pfx("2.0.0.0/8")) { entry in
			if var entry = consume entry {
				#expect(entry.value == 7)
				entry.value = 9
			} else {
				Issue.record("missing route")
			}
			return .noop
		}
		remove(&table, "2.0.0.0/8", 9, [2, 1, 1])
		remove(&table, "0.0.0.0/0", 3, [1, 1, 1])
		remove(&table, "0.0.0.0/8", 5, [1, 1, 0])
		remove(&table, "1.0.32.0/23", 6, [1, 0, 0])
		remove(&table, "0.0.0.0/1", 4, [0, 0, 0])
		#expect(table.root.isEmpty == true)
	}

	@Test("iptrie::modify::test::nonmatching_fringe_exists")
	func fringe() {
		var table = SimpleTable<Int>()
		insert(&table, "0.0.0.0/8", 3, [0, 0, 1])
		insert(&table, "0.1.2.0/22", 4, [1, 1, 0])
	}

	@Test("iptrie::modify::test::nonmatching_leaf_exists")
	func leaf() {
		var table = SimpleTable<Int>()
		insert(&table, "0.2.0.0/15", 3, [0, 1, 0])
		insert(&table, "0.1.2.0/22", 4, [1, 1, 0])
	}

	private func insert(
		_ table: inout SimpleTable<Int>,
		_ text: String,
		_ value: Int,
		_ shape: [Int]
	) {
		for expected: Int? in [nil, value] {
			let old = table.modify(IPPrefix.pfx(text)) { entry in
				let actual = entry?.value
				#expect(actual == expected)
				return .insert(value)
			}
			#expect(old == expected)
		}
		#expect(table.root.routeShape() == shape)
	}

	private func remove(
		_ table: inout SimpleTable<Int>,
		_ text: String,
		_ value: Int,
		_ shape: [Int]
	) {
		for expected: Int? in [value, nil] {
			let old = table.modify(IPPrefix.pfx(text)) { entry in
				let actual = entry?.value
				#expect(actual == expected)
				return .remove
			}
			#expect(old == expected)
		}
		#expect(table.root.routeShape() == shape)
	}
}
