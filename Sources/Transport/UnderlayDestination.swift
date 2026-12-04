// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Both the transport and its endpoint participate in grouping identity.
/// Endpoint stays generic so callers can supply their own address representation.
package struct UnderlayDestination<Endpoint: Hashable>: Hashable {
	package let transport: UnderlayTransportID
	package let endpoint: Endpoint

	package init(
		transport: UnderlayTransportID,
		endpoint: Endpoint
	) {
		self.transport = transport
		self.endpoint = endpoint
	}
}

extension UnderlayDestination: Sendable where Endpoint: Sendable {}
