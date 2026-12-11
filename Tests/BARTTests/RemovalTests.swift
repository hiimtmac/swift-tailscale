// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_bart/src.

import BART
import Bits
import Compatibility
import Testing

@Suite("ts_bart")
struct RemovalTests {
	@Test("iptrie::test::bart_examples_insert_get_delete")
	func example() {
		var table = SimpleTable<Int>()
		table.insert(IPPrefix.pfx("10.0.0.0/8"), 100)
		table.insert(IPPrefix.pfx("10.1.0.0/16"), 200)
		table.insert(IPPrefix.pfx("2001:db8::/32"), 300)
		#expect(table.lookupPrefixExact(IPPrefix.pfx("10.1.0.0/16")) == 200)
		#expect(table.remove(IPPrefix.pfx("10.0.0.0/8")) == 100)
		#expect(table.lookupPrefixExact(IPPrefix.pfx("10.0.0.0/8")) == nil)
	}

	@Test("iptrie::test::bart_insert_delete_examples")
	func examples() {
		for row in insertionShapeCases.split(separator: "\n") {
			let parts = row.split(separator: "|", omittingEmptySubsequences: false)
			let counts = parts[0].split(separator: " ").map { Int($0)! }
			let prefixes = parts[1].split(separator: " ").map { IPPrefix.pfx(String($0)) }
			var table = SimpleTable<Int>()
			for prefix in prefixes { #expect(table.insert(prefix, 0) == nil) }
			#expect(table.root.routeShape() == counts)
			for prefix in prefixes {
				#expect(table.remove(prefix) == 0)
				#expect(table.remove(prefix) == nil)
			}
			#expect(table.root.routeShape() == [0, 0, 0])
			#expect(table.root.isEmpty == true)
			#expect(table.count == 0)
		}
	}

	@Test("table::RoutingTable::remove")
	func remove() {
		var table = Table<Int>()
		let prefix = IPPrefix.pfx("0.0.0.0/0")
		#expect(table.remove(prefix) == nil)
		#expect(table.insert(prefix, 12) == nil)
		#expect(table.remove(prefix) == 12)
	}

	@Test("iptrie::test::insert_remove")
	func insertRemove() {
		// Deterministic coverage of upstream's unique-prefix property domain:
		// IPv4 lengths 0..<4, IPv6 lengths 0..<16, deduplicating shared slots.
		// ReferenceTests adds whole-table Rust-generated operation transcripts.
		for offset in 0..<16 {
			var table = SimpleTable<Int>()
			var prefixes: [IPPrefix] = []
			for i in 0..<128 {
				let ipv4 = i % 2 == 0
				let length = UInt8((i + offset) % (ipv4 ? 4 : 16))
				let a = UInt8(i * 73 & 255)
				let address: IPAddress =
					ipv4
					? .v4([a, UInt8(i), 0, 0])
					: .v6([a, UInt8(i), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
				let prefix = IPPrefix(address, length: length).truncated
				let octets = prefix.significantOctets()
				let equivalent = prefixes.contains { stored in
					stored.length == length && stored.significantOctets() == octets
				}
				if !equivalent { prefixes.append(prefix) }
			}
			for (i, prefix) in prefixes.enumerated() { #expect(table.insert(prefix, i) == nil) }
			#expect(table.root.routeShape().reduce(0, +) == prefixes.count)
			for (i, prefix) in prefixes.enumerated() { #expect(table.remove(prefix) == i) }
			#expect(table.root.isEmpty == true)
		}
	}
}

extension Node where Value == Int {
	func routeShape() -> [Int] {
		var result = [self.prefixes.count, 0, 0]
		self.forEachDescendant { _, child in
			switch child {
			case .path(let box): result[0] += box.value.prefixes.count
			case .leaf: result[1] += 1
			case .fringe: result[2] += 1
			}
		}
		return result
	}
}
