// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An address and a count of significant leading bits, like Rust's IpNet.
/// Construction preserves host bits; insertion explicitly truncates them.

@usableFromInline
package struct IPPrefix: Sendable, Equatable {
	@usableFromInline
	package let address: IPAddress
	package let length: UInt8

	package init(
		_ address: IPAddress,
		length: UInt8
	) {
		precondition(Int(length) <= address.byteCount * 8, "prefix exceeds address width")
		self.address = address
		self.length = length
	}

	@usableFromInline
	package var truncated: Self { Self(address.masked(to: length), length: length) }
	@usableFromInline
	package var fullStrides: Int { Int(length / 8) }
	@usableFromInline
	package var overflowBits: UInt8 { length % 8 }

	@usableFromInline
	package func isFringe(at depth: Int) -> Bool {
		Int(length) == (depth + 1) * 8
	}

	@usableFromInline
	package func contains(_ other: IPAddress) -> Bool {
		// XOR marks differing bits; its leading zeros are the shared prefix length.
		// Network-order integers make the first address byte the most significant.
		switch (address, other) {
		case (.v4(let stored), .v4(let query)):
			let difference =
				stored.span.bytes.load(fromByteOffset: 0, as: UInt32.self).bigEndian
				^ query.span.bytes.load(fromByteOffset: 0, as: UInt32.self).bigEndian
			return difference.leadingZeroBitCount >= Int(length)
		case (.v6(let stored), .v6(let query)):
			let difference =
				stored.span.bytes.load(fromByteOffset: 0, as: UInt128.self).bigEndian
				^ query.span.bytes.load(fromByteOffset: 0, as: UInt128.self).bigEndian
			return difference.leadingZeroBitCount >= Int(length)
		default: return false
		}
	}
}
