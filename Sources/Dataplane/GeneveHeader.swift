// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned dispatch metadata. Go skips a fixed eight bytes, even when option/critical
/// bits are set. This does not implement peer-relay negotiation.
@usableFromInline
package struct GeneveHeader: Equatable, Sendable {
	@usableFromInline
	package let control: Bool
	@usableFromInline
	package let virtualNetworkID: UInt32

	@inlinable
	init(_ validated: Span<UInt8>) {
		// RFC 8926: bit 7 of byte 1 is O (control); bytes 4-6 hold the 24-bit VNI.
		control = validated[1] & 0x80 != 0
		virtualNetworkID = validated.bytes.load(fromByteOffset: 4, as: UInt32.self).bigEndian >> 8
	}
}
