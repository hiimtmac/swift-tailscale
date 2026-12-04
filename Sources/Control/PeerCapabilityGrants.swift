// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Rust ts_packetfilter ignores CapGrant.
package import BART

/// Application capabilities that the tailnet policy grants to peers, kept from
/// the packet filter's CapGrant rules. Network permission stays in the packet
/// filter; these grants only answer which capabilities a peer holds.
package struct PeerCapabilityGrants: Sendable, Equatable {
	struct Grant: Sendable, Equatable {
		var sources: [IPPrefix]
		var destinations: [IPPrefix]
		var capabilities: [String: [RawJSON]]
	}

	/// Named rulesets keyed by UTF-8 bytes, so distinct spellings stay distinct,
	/// as in the packet filter state.
	private var rulesets: [[UInt8]: [Grant]] = [:]

	package init() {}

	/// Applies one map response's filters with the packet filter's rules: a nil
	/// "*" clears everything, a legacy filter replaces "base", and each named
	/// update replaces or (when empty or nil) removes its ruleset.
	package mutating func apply(
		packetFilter: [FilterRule]?,
		updates: [String: [FilterRule]?]
	) {
		if updates.contains(where: { $0.key == "*" && $0.value == nil }) {
			rulesets.removeAll()
		} else if let packetFilter {
			replace("base", with: packetFilter)
		}
		for (name, rules) in updates where !(name == "*" && rules == nil) {
			replace(name, with: rules ?? [])
		}
	}

	private mutating func replace(_ name: String, with rules: [FilterRule]) {
		let grants = rules.flatMap(Self.grants)
		rulesets[Array(name.utf8)] = grants.isEmpty ? nil : grants
	}

	private static func grants(_ rule: FilterRule) -> [Grant] {
		guard let capGrant = rule.capGrant, !capGrant.isEmpty else { return [] }
		// Go matches capability grants by source address only; node-capability
		// sources select network rules, not grants.
		let sources = rule.srcIPs.flatMap { source -> [IPPrefix] in
			guard case .ipRange(let range) = source else { return [] }
			return range.prefixes.map(\.prefix)
		}
		guard !sources.isEmpty else { return [] }
		return capGrant.map {
			Grant(sources: sources, destinations: $0.dsts.map(\.prefix), capabilities: $0.peerCaps)
		}
	}

	/// The capabilities `source` holds toward `destination`, with each value's
	/// raw JSON text. Values from several grants of one capability are joined in
	/// ruleset-name and rule order, as Go concatenates its named filters.
	package func capabilities(from source: IPAddress, to destination: IPAddress) -> [String: [String]] {
		var result: [String: [String]] = [:]
		for name in rulesets.keys.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
			for grant in rulesets[name]! where grant.sources.contains(where: { $0.contains(source) }) {
				guard grant.destinations.contains(where: { $0.contains(destination) }) else { continue }
				for (capability, values) in grant.capabilities where !capability.isEmpty {
					result[capability, default: []].append(contentsOf: values.map(\.text))
				}
			}
		}
		return result
	}
}
