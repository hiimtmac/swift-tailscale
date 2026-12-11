// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// A TCP address and port, retaining the IP address family.
package struct TCPEndpoint: Sendable, Hashable {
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
