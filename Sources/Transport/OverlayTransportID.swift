// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Identifies a local recipient of cleartext overlay packets.
package struct OverlayTransportID: Hashable, Sendable {
	package let rawValue: UInt32

	package init(_ rawValue: UInt32) {
		self.rawValue = rawValue
	}
}
