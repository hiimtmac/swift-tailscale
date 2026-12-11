// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// Preserves host bits, like Rust's IpNet. Prefix length participates in identity.
package struct InterfaceAddress: Hashable, Sendable {
	package let address: IPAddress
	package let prefixLength: UInt8

	package init(
		_ address: IPAddress,
		prefixLength: UInt8
	) {
		precondition(Int(prefixLength) <= address.byteCount * 8)
		self.address = address
		self.prefixLength = prefixLength
	}
}
