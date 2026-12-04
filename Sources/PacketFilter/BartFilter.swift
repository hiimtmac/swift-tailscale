// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Compatibility

/// Compiled grant indexes. Rule IDs keep source/protocol/destination matches
/// attached to one rule; destination IDs keep each IP-and-port pair together.
@usableFromInline
package struct BartFilter: ~Copyable, Filter, FilterStorage, Sendable {
	var caps = CapLookup()
	var srcs = RuleTable()
	var dsts = DstMatchLookup()
	var protos = IndexedStorage<IpProto, RuleBitset>()
	var ruleNames = UniqueArray<String?>()
	var freelist = RuleBitset()
	var rulesets: [FilterString: RulesetEntry] = [:]

	struct RulesetEntry: Sendable {
		let rules: Ruleset
		let ids: [Int]
	}

	package init() {}

	package var count: Int { rulesets.count }
	var freeRuleCount: Int { freelist.countOnes }
	var ruleSlotCount: Int { ruleNames.count }
	var sourcePrefixCount: Int { srcs.count }

	package mutating func insert(
		_ name: String,
		rules: Ruleset
	) {
		remove(name)
		var ids: [Int] = []
		ids.reserveCapacity(rules.count)
		for rule in rules {
			let id: Int
			if let free = freelist.firstSet {
				id = free
				freelist.clear(free)
				ruleNames[id] = name
			} else {
				id = ruleNames.count
				ruleNames.append(name)
			}
			ids.append(id)
			for proto in rule.protos { protos.add(proto, rule: id) }
			for cap in rule.src.caps { caps.insert(cap, rule: id) }
			for prefix in rule.src.pfxs { srcs.modify(prefix) { RouteModification.addFilterBit($0, id) } }
			for dst in rule.dst { dsts.insert(id, dst: dst) }
		}
		rulesets[FilterString(name)] = RulesetEntry(rules: rules, ids: ids)
		compact()
	}

	package mutating func remove(_ name: String) {
		guard let entry = rulesets.removeValue(forKey: FilterString(name)) else { return }
		for (id, rule) in zip(entry.ids, entry.rules) {
			ruleNames[id] = nil
			freelist.set(id)
			for proto in rule.protos { protos.subtract(proto, rule: id) }
			for cap in rule.src.caps { caps.remove(id, cap: cap) }
			for prefix in rule.src.pfxs { srcs.modify(prefix) { RouteModification.removeFilterBit($0, id) } }
			for dst in rule.dst { dsts.remove(id, dst: dst) }
		}
		compact()
	}

	private mutating func compact() {
		while !ruleNames.isEmpty, ruleNames[ruleNames.count - 1] == nil { ruleNames.removeLast() }
		freelist.zeroFrom(ruleNames.count)
	}

	package mutating func clear() {
		caps.clear()
		srcs.clear()
		dsts.clear()
		protos.clear()
		ruleNames.removeAll()
		freelist.clearAll()
		rulesets.removeAll()
	}

	private func lookup(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Int? {
		var matches = self.caps.lookup(caps)
		// Every matching source prefix grants, as in Go and MapFilter.
		// tailscale-rs (v0.7.1) uses longest-prefix lookup here, so a narrower rule hid a broader one's grant.
		// Approved divergence F1: `PacketFilter.docc/PacketFilterEvaluation.md`.
		srcs.forEachMatch(packet.src) { matches.formUnion($0) }
		if matches.isEmpty { return nil }
		if protos.withValue(packet.ipProto, { matches.formIntersection($0) }) == nil {
			matches.clearAll()
		}
		// Select the first eligible rule directly instead of materializing every
		// destination rule and intersecting another bitmap.
		return dsts.firstMatch(packet.dst, port: packet.port, among: matches)
	}

	@usableFromInline
	package func matchFor(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> String? {
		guard let id = lookup(packet, caps: caps) else { return nil }
		return ruleNames[id]
	}

	@usableFromInline
	package func matches(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Bool {
		lookup(packet, caps: caps) != nil
	}
}
