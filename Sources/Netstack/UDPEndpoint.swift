// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// An IP address and UDP port. Retains the address family, including mapped IPv6.
package struct UDPEndpoint: Sendable, Hashable {
	package let address: IPAddress
	package let port: UInt16

	package init(
		address: IPAddress,
		port: UInt16
	) {
		self.address = address
		self.port = port
	}
}
