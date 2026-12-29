// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// Simple, byte-ordered ruleset evaluation, matching Rust's BTreeFilter.
/// Keeping rules beside their sorted names avoids hashing on packet checks.
/// Updates retain value snapshots.
package struct MapFilter: Filter, FilterStorage, Sendable {
	private struct Entry: Sendable {
		let name: FilterString
		var rules: Ruleset
	}

	private var entries: [Entry] = []

	package init() {}

	package var count: Int { entries.count }

	package mutating func insert(
		_ name: String,
		rules: Ruleset
	) {
		let key = FilterString(name)
		let index = insertionIndex(for: key)
		if index < entries.count, entries[index].name == key {
			entries[index].rules = rules
		} else {
			entries.insert(Entry(name: key, rules: rules), at: index)
		}
	}

	package mutating func remove(_ name: String) {
		let key = FilterString(name)
		let index = insertionIndex(for: key)
		if index < entries.count, entries[index].name == key { entries.remove(at: index) }
	}

	private func insertionIndex(for key: FilterString) -> Int {
		var lower = 0
		var upper = entries.count
		while lower < upper {
			let middle = lower + (upper - lower) / 2
			if entries[middle].name < key { lower = middle + 1 } else { upper = middle }
		}
		return lower
	}

	package mutating func clear() {
		entries.removeAll()
	}

	/// Whether a rule with a destination has a source prefix that overlaps one of
	/// `prefixes`.
	package func admits(anyOf prefixes: [IPPrefix]) -> Bool {
		entries.contains { entry in
			entry.rules.contains { rule in
				!rule.dst.isEmpty
					&& rule.src.pfxs.contains { source in
						prefixes.contains { source.contains($0.address) || $0.contains(source.address) }
					}
			}
		}
	}

	/// Replace another evaluator's rules with this coherent control snapshot.
	/// Generic storage keeps the core/map implementation available on Tier 3.
	package func copyRules<Storage: FilterStorage & ~Copyable>(to storage: inout Storage) {
		storage.clear()
		for entry in entries { storage.insert(entry.name.value, rules: entry.rules) }
	}

	package func matchFor(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> String? {
		for entry in entries {
			for rule in entry.rules where rule.matches(packet, caps: caps) { return entry.name.value }
		}
		return nil
	}
}
