// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bart/src/table/mod.rs and iptrie/mod.rs.

import BART
import Testing

@Suite("ts_bart::table::RoutingTable")
struct TableTests {
	@Test("contains")
	func contains() {
		var table = Table<Int>()
		table.insert(IPPrefix.pfx("1.2.3.0/24"), 12)
		#expect(table.contains(IPAddress.ip("1.2.3.4")) == true)
		#expect(table.contains(IPAddress.ip("1.2.4.4")) == false)
	}

	@Test("insert")
	func insert() {
		var table = Table<Int>()
		let prefix = IPPrefix.pfx("0.0.0.0/0")
		#expect(table.insert(prefix, 12) == nil)
		#expect(table.lookupPrefixExact(prefix) == 12)
		#expect(table.insert(prefix, 13) == 12)
	}

	@Test("lookup")
	func lookup() {
		var table = Table<String>()
		table.insert(IPPrefix.pfx("1.2.0.0/16"), "value")
		#expect(table.lookup(IPAddress.ip("1.2.3.4")) == "value")
	}

	@Test("lookup_prefix_exact")
	func exact() {
		var table = Table<String>()
		let prefix = IPPrefix.pfx("1.2.0.0/16")
		table.insert(prefix, "route")
		#expect(table.lookupPrefixExact(prefix) == "route")
		#expect(table.lookupPrefixExact(IPPrefix.pfx("1.2.3.0/24")) == nil)
	}

	@Test("lookup_prefix")
	func prefix() {
		var table = Table<Int>()
		table.insert(IPPrefix.pfx("1.2.0.0/16"), 1234)
		#expect(table.lookupPrefix(IPPrefix.pfx("1.2.3.4/30")) == 1234)
	}

	@Test("lookup_prefix_lpm")
	func prefixLPM() {
		var table = Table<Bool>()
		let prefix = IPPrefix.pfx("1.2.0.0/16")
		table.insert(prefix, true)
		let match = table.lookupPrefixLPM(IPPrefix.pfx("1.2.12.143/32"))
		#expect(match?.prefix == prefix)
		#expect(match?.value == true)
	}

	@Test("size")
	func size() {
		var table = Table<Bool>()
		#expect(table.count == 0)
		table.insert(IPPrefix.pfx("0.0.0.0/0"), true)
		#expect(table.count == 1)
	}
}

@Suite("ts_bart::iptrie")
struct IPTrieTests {
	@Test("contains")
	func contains() {
		var table = SimpleTable<Int>()
		table.insert(IPPrefix.pfx("0.0.0.0/4"), 12)
		#expect(table.contains(IPAddress.ip("0.1.2.3")) == true)
		#expect(table.contains(IPAddress.ip("128.1.2.3")) == false)
	}

	@Test("test::bart_examples_insert_get_delete — insertion and exact lookup")
	func insertGet() {
		var table = SimpleTable<Int>()
		#expect(table.insert(IPPrefix.pfx("10.0.0.0/8"), 100) == nil)
		#expect(table.insert(IPPrefix.pfx("10.1.0.0/16"), 200) == nil)
		#expect(table.insert(IPPrefix.pfx("2001:db8::/32"), 300) == nil)
		#expect(table.lookupPrefixExact(IPPrefix.pfx("10.1.0.0/16")) == 200)
	}
}

extension IPAddress {
	// Test-only parsing of the upstream's fixed address literals. Production APIs
	// accept inline address bytes; text parsing is not part of the BART algorithm.
	static func ip(_ text: String) -> IPAddress {
		if text.contains(".") {
			let bytes = text.split(separator: ".").map { UInt8($0)! }
			precondition(bytes.count == 4)
			return .v4([bytes[0], bytes[1], bytes[2], bytes[3]])
		}
		let halves = text.split(separator: "::", omittingEmptySubsequences: false)
		let left = halves[0].split(separator: ":").map { UInt16($0, radix: 16)! }
		let right =
			halves.count == 2 ? halves[1].split(separator: ":").map { UInt16($0, radix: 16)! } : []
		let words = left + Array(repeating: UInt16(0), count: 8 - left.count - right.count) + right
		let bytes = InlineArray<16, UInt8> { i in
			i % 2 == 0 ? UInt8(words[i / 2] >> 8) : UInt8(truncatingIfNeeded: words[i / 2])
		}
		return .v6(bytes)
	}
}

extension IPPrefix {
	static func pfx(_ text: String) -> IPPrefix {
		let parts = text.split(separator: "/")
		return IPPrefix(IPAddress.ip(String(parts[0])), length: UInt8(parts[1])!).truncated
	}
}
