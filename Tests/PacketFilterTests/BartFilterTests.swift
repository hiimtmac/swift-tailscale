// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1.

import BART
import Testing

@testable import PacketFilter

@Suite("ts_bart_packetfilter::test")
struct BartFilterTests {
	@Test("basic") func basic() {
		var filter = BartFilter()
		#expect((filter.integrityIsValid) == true)
		filter.insert("abc", rules: [Rule.filterRule()])
		#expect((filter.integrityIsValid) == true)
		#expect((filter.matches(PacketInfo.filterPacket())) == true)
		filter.remove("abc")
		#expect((filter.integrityIsValid) == true)
	}

	@Test("repeated_dst") func repeated() {
		var filter = BartFilter()
		filter.insert(
			"",
			rules: [Rule.filterRule(dst: [DstMatch.filterDst(["128.0.0.0/1"]), DstMatch.filterDst(["0.0.0.0/0"])])]
		)
		#expect((filter.integrityIsValid) == true)
		filter.remove("")
		#expect((filter.integrityIsValid) == true)
	}

	@Test("rules_in_same_ruleset_distinct") func distinct() {
		var filter = BartFilter()
		filter.insert(
			"a",
			rules: [
				Rule.filterRule(
					["128.0.0.0/1"],
					caps: [],
					protos: [.tcp, .udp],
					dst: [DstMatch.filterDst(["0.0.0.0/0"], 80, 80)]
				),
				Rule.filterRule(
					[],
					caps: ["mycap"],
					protos: [.tcp, .udp],
					dst: [DstMatch.filterDst(["0.0.0.0/0"], 123, 124)]
				),
			]
		)
		#expect((!filter.matches(PacketInfo.filterPacket("128.1.1.1", "1.1.1.1", 123, .udp))) == true)
		#expect(
			(!filter.matches(PacketInfo.filterPacket("0.1.1.1", "1.1.1.1", 80, .udp), caps: ["mycap"].span)) == true
		)
	}

	@Test("compaction") func compaction() {
		var filter = BartFilter()
		for name in ["abc", "def", "ghi"] { filter.insert(name, rules: [Rule()]) }
		filter.remove("abc")
		#expect(filter.freeRuleCount == 1 && filter.ruleSlotCount == 3 && filter.count == 2)
		filter.remove("ghi")
		#expect(filter.freeRuleCount == 1 && filter.ruleSlotCount == 2 && filter.count == 1)
		filter.remove("def")
		#expect(filter.freeRuleCount == 0 && filter.ruleSlotCount == 0 && filter.count == 0)
	}

	@Test("prop_basic") func property() {
		var rng = FilterRandom()
		for _ in 0..<256 {
			let proto = IpProto(Int64(bitPattern: rng.state))
			let src = rng.next(2) == 0 ? "10.0.0.0/8" : "2001:db8::/32"
			let dst = rng.next(2) == 0 ? "127.0.0.0/8" : "fd00::/8"
			let first = UInt16(rng.next(65536))
			let last = UInt16(rng.next(65536))
			let rule = Rule.filterRule(
				[src],
				caps: ["test"],
				protos: [proto],
				dst: [DstMatch.filterDst([dst], min(first, last), max(first, last))]
			)
			var filter = BartFilter()
			filter.insert("test", rules: [rule])
			#expect((filter.integrityIsValid) == true)
			let packet = PacketInfo(
				src: rule.src.pfxs[0].address,
				dst: rule.dst[0].ips[0].address,
				ipProto: proto,
				port: rule.dst[0].ports.first
			)
			#expect((filter.matches(packet, caps: ["test"].span)) == true)
			filter.remove("test")
			#expect((filter.integrityIsValid) == true)
			#expect(
				filter.ruleSlotCount == 0 && filter.freeRuleCount == 0 && filter.count == 0
					&& filter.sourcePrefixCount == 0
			)
		}
	}

	@Test("saved proptest regressions and update reuse")
	func regressions() {
		let prefixes = filterRegressionPrefixes.split(separator: "\n").map(String.init)
		let rules = [
			Rule.filterRule(prefixes, caps: [], dst: [DstMatch.filterDst(["0.0.0.0/7"])]),
			Rule.filterRule(caps: []),
			Rule.filterRule(dst: [
				DstMatch.filterDst(["64.0.0.0/2"]), DstMatch.filterDst(["0.0.0.0/0"]),
				DstMatch.filterDst(["0.0.0.0/0"]),
			]),
		]
		for rule in rules {
			var filter = BartFilter()
			filter.insert("", rules: [rule])
			#expect((filter.integrityIsValid) == true)
			filter.remove("")
			#expect(filter.integrityIsValid && filter.sourcePrefixCount == 0)
		}
		var filter = BartFilter()
		// More than 64 rule and destination IDs exercises spilled bitsets.
		filter.insert("many", rules: (0..<160).map { Rule.filterRule(caps: ["cap-\($0)"]) })
		#expect(filter.integrityIsValid && filter.matches(PacketInfo.filterPacket()))
		filter.insert("keep", rules: [Rule.filterRule()])
		filter.remove("many")
		filter.insert("reuse", rules: Array(repeating: Rule.filterRule(), count: 80))
		#expect((filter.integrityIsValid) == true)
		filter.applyUpdate(updates: ["*": nil, "last": [Rule.filterRule()]])
		#expect(filter.count == 1 && filter.matchFor(PacketInfo.filterPacket()) == "last")
	}

	/// v0.6.1 used source LPM here, so the narrow UDP rule hid the wide TCP grant;
	/// all matching sources now grant (F1, `PacketFilter.docc/PacketFilterEvaluation.md`).
	@Test("source union, destination correlation and rule-ID name selection")
	func pinnedBehavior() {
		var map = MapFilter()
		var bart = BartFilter()
		let wide = Rule.filterRule(protos: [.tcp], dst: [DstMatch.filterDst(["0.0.0.0/0"], 80, 80)])
		let narrow = Rule.filterRule(["1.2.3.0/24"], caps: [], protos: [.udp], dst: wide.dst)
		for name in ["z", "a"] {
			map.insert(name, rules: [wide])
			bart.insert(name, rules: [wide])
		}
		let packet = PacketInfo.filterPacket("1.2.3.4", "5.6.7.8", 80, .tcp)
		#expect(map.matchFor(packet) == "a" && bart.matchFor(packet) == "z")
		map.insert("narrow", rules: [narrow])
		bart.insert("narrow", rules: [narrow])
		#expect(map.matches(packet) && bart.matches(packet))
		#expect((bart.matches(packet, caps: [""].span)) == true)
		bart.clear()
		let rule = Rule.filterRule(dst: [
			DstMatch.filterDst(["10.0.0.0/8"], 80, 80), DstMatch.filterDst(["20.0.0.0/8"], 443, 443),
		])
		bart.insert("pair", rules: [rule])
		#expect((!bart.matches(PacketInfo.filterPacket("1.2.3.4", "10.1.2.3", 443))) == true)
		#expect((bart.matches(PacketInfo.filterPacket("1.2.3.4", "10.1.2.3", 80))) == true)
	}
}

/// Approved divergences F1/F2 from v0.6.1, matching Go and MapFilter:
/// `Sources/PacketFilter/PacketFilter.docc/PacketFilterEvaluation.md`.
@Suite("BART filter grant semantics")
struct BartFilterGrantTests {
	@Test("A narrower source prefix does not hide a broader rule's grant")
	func overlappingSources() {
		var filter = BartFilter()
		filter.insert(
			"grants",
			rules: [
				Rule.filterRule(["10.0.0.0/8"], protos: [.tcp], dst: [DstMatch.filterDst(["192.0.2.1/32"], 443, 443)]),
				Rule.filterRule(["10.1.0.0/16"], protos: [.tcp], dst: [DstMatch.filterDst(["192.0.2.2/32"], 22, 22)]),
			]
		)
		#expect((filter.matches(PacketInfo.filterPacket("10.1.2.3", "192.0.2.1", 443, .tcp))) == true)
		#expect((filter.matches(PacketInfo.filterPacket("10.1.2.3", "192.0.2.2", 22, .tcp))) == true)
		#expect((filter.matches(PacketInfo.filterPacket("10.2.0.1", "192.0.2.2", 22, .tcp))) == false)
	}

	@Test("Near-full port ranges exclude their missing port", arguments: [(UInt16(0), UInt16(65534)), (1, 65535)])
	func nearFullPorts(range: (UInt16, UInt16)) {
		var filter = BartFilter()
		filter.insert("ports", rules: [Rule.filterRule(dst: [DstMatch.filterDst(["0.0.0.0/0"], range.0, range.1)])])
		let excluded: UInt16 = range.0 == 0 ? 65535 : 0
		#expect((filter.matches(PacketInfo.filterPacket("1.2.3.4", "5.6.7.8", excluded))) == false)
		#expect((filter.matches(PacketInfo.filterPacket("1.2.3.4", "5.6.7.8", 1000))) == true)
	}
}
