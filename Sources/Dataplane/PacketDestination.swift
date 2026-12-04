// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Tunnel

extension Packet {
	/// Matches ts_packet::PacketMut::get_dst_addr, not full IP validation.
	/// IHL, declared lengths, checksums and extension headers belong to other stages.
	package static func destination(_ bytes: Span<UInt8>) -> IPAddress? {
		guard !bytes.isEmpty else { return nil }
		switch bytes[0] >> 4 {
		case 4:
			guard bytes.count >= 20 else { return nil }
			return .v4(bytes.bytes.load(fromByteOffset: 16, as: InlineArray<4, UInt8>.self))
		case 6:
			guard bytes.count >= 40 else { return nil }
			return .v6(bytes.bytes.load(fromByteOffset: 24, as: InlineArray<16, UInt8>.self))
		default:
			return nil
		}
	}

	// End the byte-view borrow before the caller moves the packet into its output.
	func destination() -> IPAddress? {
		Self.destination(bytes)
	}
}
