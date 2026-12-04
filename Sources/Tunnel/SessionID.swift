// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A peer-selected identifier, encoded as a little-endian UInt32 on the wire.
/// This is an identifier, not a cryptographic key or a globally unique value.
@usableFromInline
package struct SessionID: Hashable, Comparable, Sendable {
	package let rawValue: UInt32

	package init(_ rawValue: UInt32 = 0) {
		self.rawValue = rawValue
	}

	package static func random() -> Self {
		Self(UInt32.random(in: .min ... .max))
	}

	@usableFromInline
	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.rawValue < rhs.rawValue
	}
}
