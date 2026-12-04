// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An IP protocol number, including Tailscale-specific values outside 0...255.
/// Keep the reference's signed 64-bit domain even on 32-bit Wasm targets.
package struct IpProto: Sendable, Hashable, Comparable {
	package let rawValue: Int64

	package init(_ rawValue: Int64) {
		self.rawValue = rawValue
	}

	package static let icmp = Self(1)
	package static let icmpv6 = Self(58)
	package static let tcp = Self(6)
	package static let udp = Self(17)
	/// Tailscale's in-tunnel TSMP messages.
	package static let tsmp = Self(99)

	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.rawValue < rhs.rawValue
	}
}
