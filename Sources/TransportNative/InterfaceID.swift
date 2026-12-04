// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct InterfaceID: Hashable, Sendable, Comparable {
	package enum Source: String, Sendable {
		case linux = "rtnetlink"
		case bsd = "pf_route"
		case replay = "test"
	}
	package let source: Source
	package let index: UInt64

	package init(
		source: Source,
		index: UInt64
	) {
		self.source = source
		self.index = index
	}

	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.source == rhs.source ? lhs.index < rhs.index : lhs.source.rawValue < rhs.source.rawValue
	}
}
