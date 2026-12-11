// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned 96-bit transaction identity. It can survive the receive buffer's lifetime.
package struct STUNTransactionID: Hashable, Sendable {
	package let bytes: InlineArray<12, UInt8>

	package init(bytes: InlineArray<12, UInt8>) {
		self.bytes = bytes
	}

	package init() {
		var random = SystemRandomNumberGenerator()
		bytes = InlineArray { _ in UInt8.random(in: .min ... .max, using: &random) }
	}

	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		for i in 0..<12 where lhs.bytes[i] != rhs.bytes[i] { return false }
		return true
	}

	package func hash(into hasher: inout Hasher) {
		#if APPLE_26_SUBSTITUTES
			let byteSpan = bytes.span
			for index in byteSpan.indices {
				let byte = byteSpan[index]
				hasher.combine(byte)
			}
		#else
			for byte in bytes { hasher.combine(byte) }
		#endif
	}
}
