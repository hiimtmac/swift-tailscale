// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// A source rule: either an IP prefix or a node capability may grant access.
/// Capability strings come from peer metadata, not from the packet itself.
package struct SrcMatch: Sendable, Equatable {
	package var pfxs: [IPPrefix]
	package var caps: [String]

	package init(
		pfxs: [IPPrefix] = [],
		caps: [String] = []
	) {
		self.pfxs = pfxs
		self.caps = caps
	}

	package func matches(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> Bool {
		if pfxs.contains(where: { $0.contains(packet.src) }) { return true }
		#if APPLE_26_SUBSTITUTES
			for index in caps.indices {
				let cap = caps[index]
				if self.caps.contains(where: { FilterString($0) == FilterString(cap) }) { return true }
			}
		#else
			for cap in caps {
				if self.caps.contains(where: { FilterString($0) == FilterString(cap) }) { return true }
			}
		#endif
		return false
	}
}
