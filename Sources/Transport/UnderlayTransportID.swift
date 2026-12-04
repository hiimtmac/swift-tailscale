// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Identifies a transport carrying encrypted traffic to remote endpoints.
package struct UnderlayTransportID: Hashable, Sendable {
	package let rawValue: UInt32

	package init(_ rawValue: UInt32) {
		self.rawValue = rawValue
	}
}
