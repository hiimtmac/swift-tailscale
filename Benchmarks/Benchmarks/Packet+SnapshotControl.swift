// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tunnel

extension Packet {
	/// Retain the original public conversion as a historical benchmark control.
	/// Keep its out-of-line call boundary; production receives now build arrays
	/// directly from the socket ring instead of copying an intermediate packet.
	@inline(never)
	func copiedBytes() -> [UInt8] {
		let bytes = self.bytes
		return Array(capacity: bytes.count) { output in
			#if APPLE_26_SUBSTITUTES
				for index in bytes.indices {
					let byte = bytes[index]
					output.append(byte)
				}
			#else
				for byte in bytes { output.append(byte) }
			#endif
		}
	}
}
