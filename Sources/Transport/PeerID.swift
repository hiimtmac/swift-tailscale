// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Transport-level peer identity; converted to a Tunnel.PeerID at assembly.
@usableFromInline
package struct PeerID: Hashable, Sendable {
	@usableFromInline
	package let rawValue: UInt32

	@inlinable
	package init(_ rawValue: UInt32) {
		self.rawValue = rawValue
	}
}
