// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1.

import BART
import Bits
import Testing

@testable import PacketFilter

@Suite("ts_bart_packetfilter::cap_lookup::test")
struct CapLookupTests {
	@Test("compaction") func compaction() {
		var lookup = CapLookup()
		for name in ["abc", "def", "ghi"] { lookup.insert(name, rule: 0) }
		lookup.remove(0, cap: "abc")
		#expect(lookup.freelist.filterBits() == [0])
		lookup.remove(0, cap: "def")
		#expect(lookup.freelist.filterBits() == [0, 1])
		lookup.remove(0, cap: "ghi")
		#expect(lookup.slotCount == 0 && lookup.count == 0)
		#expect((lookup.freelist.isEmpty) == true)
		lookup.insert("abc", rule: 0)
		lookup.insert("def", rule: 0)
		lookup.remove(0, cap: "def")
		#expect(lookup.freelist.isEmpty && lookup.slotCount == 1)
	}

	@Test("random_ops") func randomOps() {
		var lookup = CapLookup()
		var rng = FilterRandom()
		var model: [String: Set<Int>] = [:]
		for _ in 0..<2000 {
			let name = "cap-\(rng.next(9))"
			let id = rng.next(1024)
			switch rng.next(12) {
			case 0:
				lookup.clear()
				model.removeAll()
			case 1...4:
				lookup.remove(id, cap: name)
				model[name]?.remove(id)
			default:
				lookup.insert(name, rule: id)
				model[name, default: []].insert(id)
			}
			#expect(lookup.lookup([name].span).filterBits() == (model[name] ?? []).sorted())
			#expect((lookup.integrityIsValid) == true)
		}
	}
}

@Suite("ts_bart_packetfilter::dst_port::test")
struct DstMatchLookupTests {
	@Test("basic") func basic() {
		var lookup = DstMatchLookup()
		lookup.insert(1, dst: DstMatch.filterDst(["0.0.0.0/0"]))
		check(lookup, "1.2.3.4", [1])
	}

	@Test("disjoint_rules") func disjoint() {
		var lookup = DstMatchLookup()
		lookup.insert(0, dst: DstMatch.filterDst(["0.0.0.0/0"]))
		lookup.insert(1, dst: DstMatch.filterDst(["127.0.0.0/16"]))
		check(lookup, "1.2.3.4", [0])
		check(lookup, "127.0.123.1", [0, 1])
	}

	@Test("overlapping_rules") func overlap() {
		var lookup = DstMatchLookup()
		lookup.insert(0, dst: DstMatch.filterDst(["127.0.0.0/16", "0.0.0.0/0"]))
		lookup.insert(1, dst: DstMatch.filterDst(["0.0.0.0/0"]))
		check(lookup, "1.2.3.4", [0, 1])
		check(lookup, "127.0.123.1", [0, 1])
		#expect((lookup.integrityIsValid) == true)
	}

	@Test("shared_crossrule_defn") func shared() {
		var lookup = DstMatchLookup()
		for id in [0, 1] { lookup.insert(id, dst: DstMatch.filterDst(["0.0.0.0/0"])) }
		check(lookup, "1.2.3.4", [0, 1])
		#expect((lookup.integrityIsValid) == true)
	}

	@Test("repeated_rule") func repeated() {
		repeated(secondID: 0)
	}

	@Test("different_rule_same_match") func different() {
		repeated(secondID: 1)
	}

	private func repeated(secondID: Int) {
		var lookup = DstMatchLookup()
		lookup.insert(0, dst: DstMatch.filterDst(["64.0.0.0/2"]))
		lookup.insert(0, dst: DstMatch.filterDst(["0.0.0.0/0"]))
		lookup.insert(secondID, dst: DstMatch.filterDst(["0.0.0.0/0"]))
		check(lookup, "1.2.3.4", secondID == 0 ? [0] : [0, 1])
		#expect((lookup.integrityIsValid) == true)
	}

	@Test("compaction") func compaction() {
		var lookup = DstMatchLookup()
		for n: UInt16 in [1, 2, 3] { lookup.insert(0, dst: DstMatch.filterDst([], 0, n)) }
		lookup.remove(0, dst: DstMatch.filterDst([], 0, 1))
		#expect(lookup.freelist.filterBits() == [0])
		lookup.remove(0, dst: DstMatch.filterDst([], 0, 2))
		#expect(lookup.freelist.filterBits() == [0, 1])
		lookup.remove(0, dst: DstMatch.filterDst([], 0, 3))
		#expect(lookup.slotCount == 0 && lookup.count == 0)
		#expect((lookup.freelist.isEmpty) == true)
		lookup.insert(0, dst: DstMatch.filterDst([], 0, 1))
		lookup.insert(0, dst: DstMatch.filterDst([], 0, 2))
		lookup.remove(0, dst: DstMatch.filterDst([], 0, 2))
		#expect(lookup.freelist.isEmpty && lookup.slotCount == 1)
	}

	@Test("random_ops") func randomOps() {
		var lookup = DstMatchLookup()
		var rng = FilterRandom()
		let dests = (0..<16).map {
			DstMatch.filterDst([$0.isMultiple(of: 2) ? "0.0.0.0/0" : "127.0.0.0/16"], UInt16($0), UInt16($0 + 20))
		}
		var model: [Int: Set<Int>] = [:]
		for _ in 0..<1000 {
			let id = rng.next(1024)
			let index = rng.next(dests.count)
			switch rng.next(12) {
			case 0:
				lookup.clear()
				model.removeAll()
			case 1...4:
				lookup.remove(id, dst: dests[index])
				model[id]?.remove(index)
			default:
				lookup.insert(id, dst: dests[index])
				model[id, default: []].insert(index)
			}
			let packet = PacketInfo.filterPacket(
				"1.2.3.4",
				rng.next(2) == 0 ? "127.0.123.1" : "1.2.3.4",
				UInt16(rng.next(40))
			)
			let expected = model.filter { _, entries in entries.contains { dests[$0].matches(packet) } }
				.keys.sorted()
			#expect(lookup.lookup(packet.dst, port: packet.port).filterBits() == expected)
			#expect((lookup.integrityIsValid) == true)
		}
	}

	private func check(
		_ lookup: borrowing DstMatchLookup,
		_ ip: String,
		_ expected: [Int]
	) {
		#expect(lookup.lookup(IPAddress.filterIP(ip), port: 0).filterBits() == expected)
	}
}

extension RuleBitset {
	func filterBits() -> [Int] {
		var result: [Int] = []
		let indices = self.bits()
		for bit in indices { result.append(bit) }
		return result
	}
}
