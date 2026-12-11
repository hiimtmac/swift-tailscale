// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Evaluate with two implementations and report disagreements synchronously.
/// The owner supplies reporting instead of coupling the core to a logging system.
package struct CheckingFilter<Primary: Filter & ~Copyable, Checked: Filter & ~Copyable>: ~Copyable,
	Filter
{
	private var primary: Primary
	private var checked: Checked
	private let report: @Sendable (FilterCheckMismatch) -> Void

	package init(
		primary: consuming Primary,
		checked: consuming Checked,
		report: @escaping @Sendable (FilterCheckMismatch) -> Void
	) {
		self.primary = primary
		self.checked = checked
		self.report = report
	}

	package func matchFor(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> String? {
		let result = primary.matchFor(packet, caps: caps)
		let comparison = checked.matchFor(packet, caps: caps)
		if result.map(FilterString.init) != comparison.map(FilterString.init) {
			report(
				FilterCheckMismatch(
					packet: packet,
					caps: snapshot(caps),
					outcome: .names(primary: result, checked: comparison)
				)
			)
		}
		return result
	}

	package func matches(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Bool {
		let result = primary.matches(packet, caps: caps)
		let comparison = checked.matches(packet, caps: caps)
		if result != comparison {
			report(
				FilterCheckMismatch(
					packet: packet,
					caps: snapshot(caps),
					outcome: .decisions(primary: result, checked: comparison)
				)
			)
		}
		return result
	}

	private func snapshot(_ caps: Span<String>) -> [String] {
		var result: [String] = []
		result.reserveCapacity(caps.count)
		#if APPLE_26_SUBSTITUTES
			for index in caps.indices {
				let cap = caps[index]
				result.append(cap)
			}
		#else
			for cap in caps { result.append(cap) }
		#endif
		return result
	}
}

extension CheckingFilter: FilterStorage
where Primary: FilterStorage & ~Copyable, Checked: FilterStorage & ~Copyable {
	package mutating func insert(
		_ name: String,
		rules: Ruleset
	) {
		primary.insert(name, rules: rules)
		checked.insert(name, rules: rules)
	}

	package mutating func remove(_ name: String) {
		primary.remove(name)
		checked.remove(name)
	}

	package mutating func clear() {
		primary.clear()
		checked.clear()
	}
}

extension CheckingFilter: Sendable
where Primary: Sendable & ~Copyable, Checked: Sendable & ~Copyable {}
