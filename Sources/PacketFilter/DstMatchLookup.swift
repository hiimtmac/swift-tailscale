// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Compatibility

// Structural keys retain prefix order and host bits, matching Rust DstMatch.
struct DestinationKey: Hashable, Sendable {
	let rule: Int
	let dst: DstMatch

	func hash(into hasher: inout Hasher) {
		hasher.combine(rule)
		hasher.combine(dst.ports)
		hasher.combine(dst.ips.count)
		for prefix in dst.ips {
			hasher.combine(prefix.length)
			hasher.combine(prefix.address.isIPv4)
			for i in 0..<prefix.address.byteCount { hasher.combine(prefix.address[i]) }
		}
	}
}

struct DstMatchLookup: ~Copyable, Sendable {
	var entries = IndexedStorage<DestinationKey, Int>()
	var dsts = RuleTable()
	var ports = PortTrie<RuleBitset>()
	var count: Int { entries.count }
	var slotCount: Int { entries.slots.count }
	var freelist: RuleBitset { borrow { entries.freelist } }

	mutating func insert(
		_ rule: Int,
		dst: DstMatch
	) {
		let key = DestinationKey(rule: rule, dst: dst)
		let id = entries.ids[key] ?? entries.insert(key, rule)
		for prefix in dst.ips { dsts.modify(prefix) { RouteModification.addFilterBit($0, id) } }
		ports.modify(dst.ports) { RouteModification.addFilterBit($0, id) }
	}

	mutating func remove(
		_ rule: Int,
		dst: DstMatch
	) {
		let key = DestinationKey(rule: rule, dst: dst)
		guard let id = entries.ids[key] else { return }
		for prefix in dst.ips { dsts.modify(prefix) { RouteModification.removeFilterBit($0, id) } }
		ports.modify(dst.ports) { RouteModification.removeFilterBit($0, id) }
		entries.remove(key)
	}

	mutating func clear() {
		entries.clear()
		dsts.clear()
		ports.clear()
	}

	func lookup(
		_ dst: IPAddress,
		port: UInt16
	) -> RuleBitset {
		let destinations = matchingDestinations(dst, port: port)
		var result = RuleBitset()
		for id in destinations.bits() {
			if let rule = entries.slots[id] { result.set(rule) }
		}
		return result
	}

	/// Destination slots can be reused independently of rule slots. Select the
	/// lowest eligible rule, stopping only at the candidate set's lower bound.
	func firstMatch(
		_ dst: IPAddress,
		port: UInt16,
		among candidates: borrowing RuleBitset
	) -> Int? {
		guard let lowerBound = candidates.firstSet else { return nil }
		let destinations = matchingDestinations(dst, port: port)
		var first: Int?
		for id in destinations.bits() {
			guard let rule = entries.slots[id], candidates.test(rule) else { continue }
			if rule == lowerBound { return rule }
			first = min(first ?? rule, rule)
		}
		return first
	}

	private func matchingDestinations(
		_ dst: IPAddress,
		port: UInt16
	) -> RuleBitset {
		var portMatches = RuleBitset()
		ports.forEachMatch(port) { portMatches.formUnion($0) }
		guard !portMatches.isEmpty else { return portMatches }
		var ipMatches = RuleBitset()
		dsts.forEachMatch(dst) { ipMatches.formUnion($0) }
		portMatches.formIntersection(ipMatches)
		return portMatches
	}
}

extension RouteModification where Value == RuleBitset {
	static func addFilterBit(
		_ entry: consuming MutableRef<RuleBitset>?,
		_ id: Int
	) -> RouteModification<
		RuleBitset
	> {
		if var entry = consume entry {
			entry.value.set(id)
			return .noop
		}
		var bits = RuleBitset()
		bits.set(id)
		return .insert(bits)
	}

	static func removeFilterBit(
		_ entry: consuming MutableRef<RuleBitset>?,
		_ id: Int
	) -> RouteModification<
		RuleBitset
	> {
		if var entry = consume entry {
			entry.value.clear(id)
			if entry.value.isEmpty { return .remove }
		}
		return .noop
	}
}
