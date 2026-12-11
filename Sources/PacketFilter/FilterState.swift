// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package let defaultRulesetName = "base"
package let clearMapKey = "*"

extension FilterStorage where Self: ~Copyable {
	/// Apply already-decoded control state. A nil dictionary value removes a
	/// named ruleset; the absent key leaves it unchanged. A nil "*" clears all
	/// old state and suppresses the legacy base update before named updates.
	package mutating func applyUpdate(
		packetFilter: Ruleset? = nil,
		updates: [String: Ruleset?] = [:]
	) {
		// The byte-keyed entry API below also preserves distinct Unicode spellings.
		applyUpdate(
			packetFilter: packetFilter,
			updates: updates.map { FilterUpdate(name: $0.key, rules: $0.value) }
		)
	}

	/// A list preserves UTF-8-distinct names that a Swift Dictionary would merge.
	/// Entries are applied in Rust BTreeMap order. Callers supply unique byte keys.
	package mutating func applyUpdate(
		packetFilter: Ruleset? = nil,
		updates: [FilterUpdate]
	) {
		let ordered = updates.sorted { FilterString($0.name) < FilterString($1.name) }
		if ordered.contains(where: { $0.name == clearMapKey && $0.rules == nil }) {
			clear()
		} else if let packetFilter {
			insert(defaultRulesetName, rules: packetFilter)
		}
		for update in ordered {
			if update.name == clearMapKey && update.rules == nil { continue }
			if let rules = update.rules, !rules.isEmpty {
				insert(update.name, rules: rules)
			} else {
				remove(update.name)
			}
		}
	}
}

package struct FilterUpdate: Sendable {
	package let name: String
	package let rules: Ruleset?

	package init(
		name: String,
		rules: Ruleset?
	) {
		self.name = name
		self.rules = rules
	}
}
