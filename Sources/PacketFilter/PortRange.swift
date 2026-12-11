// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Inclusive port endpoints, matching Rust's RangeInclusive<UInt16> storage.
/// A reversed range is representable and matches no ports. Swift's ClosedRange
/// requires ordered bounds, so it cannot preserve all upstream rule values.
package struct PortRange: Sendable, Equatable, Hashable {
	package var first: UInt16
	package var last: UInt16

	package init(
		first: UInt16,
		last: UInt16
	) {
		self.first = first
		self.last = last
	}

	package func contains(_ port: UInt16) -> Bool {
		first <= port && port <= last
	}
}
