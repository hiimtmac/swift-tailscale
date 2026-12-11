// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing

@testable import PacketFilter

@Suite("Embedded rule-table storage")
struct IndexedRuleTableTests {
	@Test("Canonical prefixes share one payload; noop retains mutation; insert replaces")
	func canonicalMutation() {
		var table = IndexedRuleTable()
		let raw = IPPrefix.filterPrefix("10.1.2.3/16")
		let canonical = IPPrefix.filterPrefix("10.1.0.0/16")
		table.modify(raw) { RouteModification.addFilterBit($0, 1) }
		table.modify(canonical) { RouteModification.addFilterBit($0, 130) }
		var calls = 0
		table.modify(raw) { entry in
			calls += 1
			if var entry = consume entry { entry.value.set(65) }
			return .noop
		}
		#expect(calls == 1)
		#expect(table.count == 1 && table.slotCount == 1)
		#expect(matches(table, "10.1.9.9") == [[1, 65, 130]])
		table.modify(raw) { _ in
			var value = RuleBitset()
			value.set(7)
			return .insert(value)
		}
		#expect(matches(table, "10.1.9.9") == [[7]])
		#expect(table.count == 1 && table.slotCount == 1)
		table.modify(raw) { _ in .remove }
		#expect(table.count == 0 && table.slotCount == 0)
	}

	@Test("Removal reuses holes, trims the tail, and never grants a stale payload")
	func slotReuse() {
		var table = IndexedRuleTable()
		for value in 0..<160 {
			let prefix = IPPrefix(IPAddress.v4([10, UInt8(value), 0, 0]), length: 16)
			table.modify(prefix) { RouteModification.addFilterBit($0, value) }
		}
		let first = IPPrefix.filterPrefix("10.0.0.0/16")
		table.modify(first) { _ in .remove }
		#expect(matches(table, "10.0.0.1").isEmpty)
		#expect(table.count == 159 && table.slotCount == 160)
		let replacement = IPPrefix.filterPrefix("192.0.2.0/24")
		table.modify(replacement) { RouteModification.addFilterBit($0, 511) }
		#expect(table.count == 160 && table.slotCount == 160)
		#expect(matches(table, "192.0.2.1") == [[511]])
		for value in (1..<160).reversed() {
			let prefix = IPPrefix(IPAddress.v4([10, UInt8(value), 0, 0]), length: 16)
			table.modify(prefix) { _ in .remove }
		}
		#expect(table.count == 1 && table.slotCount == 1)
		table.clear()
		#expect(table.count == 0 && table.slotCount == 0)
		table.modify(first) { RouteModification.addFilterBit($0, 2) }
		#expect(matches(table, "10.0.0.1") == [[2]])
		#expect(matches(table, "192.0.2.1").isEmpty)
	}

	@Test("Both address families preserve native match order across mutations")
	func differential() {
		var indexed = IndexedRuleTable()
		var native = Table<RuleBitset>()
		let prefixes = [
			"0.0.0.0/0", "10.0.0.0/8", "10.1.2.3/16", "10.1.2.3/32", "192.0.2.0/24",
			"::/0", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::1/128",
		].map(IPPrefix.filterPrefix)
		let addresses = ["10.1.2.3", "10.2.3.4", "192.0.2.1", "127.0.0.1", "2001:db8:1::1", "::1"]
		var random = FilterRandom()
		for step in 0..<1000 {
			let prefix = prefixes[random.next(prefixes.count)]
			let bit = random.next(512)
			switch random.next(12) {
			case 0:
				indexed.modify(prefix) { _ in .remove }
				native.modify(prefix) { _ in .remove }
			case 1...3:
				indexed.modify(prefix) { RouteModification.removeFilterBit($0, bit) }
				native.modify(prefix) { RouteModification.removeFilterBit($0, bit) }
			default:
				indexed.modify(prefix) { RouteModification.addFilterBit($0, bit) }
				native.modify(prefix) { RouteModification.addFilterBit($0, bit) }
			}
			#expect(indexed.count == native.count, "step \(step)")
			#expect(
				indexed.withPrefixExact(prefix) { $0.filterBits() }
					== native.withPrefixExact(prefix) { $0.filterBits() },
				"exact lookup at step \(step)"
			)
			for address in addresses {
				var expected: [[Int]] = []
				native.forEachMatch(IPAddress.filterIP(address)) { expected.append($0.filterBits()) }
				#expect(matches(indexed, address) == expected, "step \(step), \(address)")
			}
		}
	}

	@Test("Freelist reuse works beyond inline bit storage")
	func highSlotReuse() {
		var table = IndexedRuleTable()
		for value in 0..<160 {
			let prefix = IPPrefix(IPAddress.v4([10, UInt8(value), 0, 0]), length: 16)
			table.modify(prefix) { RouteModification.addFilterBit($0, value) }
		}
		table.modify(IPPrefix.filterPrefix("10.128.0.0/16")) { _ in .remove }
		table.modify(IPPrefix.filterPrefix("203.0.113.0/24")) { RouteModification.addFilterBit($0, 2048) }
		#expect(table.slotCount == 160 && table.count == 160)
		#expect(matches(table, "10.128.0.1").isEmpty)
		#expect(matches(table, "203.0.113.1") == [[2048]])
	}

	private enum Stop: Error {
		case requested
	}

	@Test("Typed visitor failure stops traversal and leaves storage usable")
	func visitorFailure() {
		var table = IndexedRuleTable()
		for prefix in ["0.0.0.0/0", "10.0.0.0/8"] {
			table.modify(IPPrefix.filterPrefix(prefix)) { RouteModification.addFilterBit($0, 1) }
		}
		var calls = 0
		do {
			try table.forEachMatch(IPAddress.filterIP("10.1.2.3")) { _ throws(Stop) in
				calls += 1
				throw .requested
			}
			Issue.record("Visitor did not throw")
		} catch {
			#expect(error == .requested)
		}
		#expect(calls == 1)
		#expect(matches(table, "10.1.2.3") == [[1], [1]])
	}

	@Test("Non-Embedded filters retain direct BART storage")
	func nativeSelection() {
		let filter = BartFilter()
		requireNativeStorage(filter.srcs)
		requireNativeStorage(filter.dsts.dsts)
	}

	private func requireNativeStorage(_ table: borrowing Table<RuleBitset>) {
		#expect(table.count == 0)
	}

	private func matches(
		_ table: borrowing IndexedRuleTable,
		_ address: String
	) -> [[Int]] {
		var result: [[Int]] = []
		table.forEachMatch(IPAddress.filterIP(address)) { result.append($0.filterBits()) }
		return result
	}
}
