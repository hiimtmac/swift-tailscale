// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Read-only evaluation, separate from mutable configuration storage.
@usableFromInline
package protocol Filter: ~Copyable {
	func matchFor(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> String?

	func matches(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Bool
}

extension Filter where Self: ~Copyable {
	package func matchFor(_ packet: PacketInfo) -> String? {
		matchFor(packet, caps: Span())
	}

	package func matches(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Bool {
		matchFor(packet, caps: caps) != nil
	}

	package func matches(_ packet: PacketInfo) -> Bool {
		matches(packet, caps: Span())
	}
}

package protocol FilterStorage: ~Copyable {
	mutating func insert(
		_ name: String,
		rules: Ruleset
	)

	mutating func remove(_ name: String)

	mutating func clear()
}
