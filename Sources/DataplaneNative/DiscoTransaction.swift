// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
/// A small owned identifier can outlive the borrowed message that contained it.
struct DiscoTransaction: Hashable, Sendable {
	let bytes: InlineArray<12, UInt8>

	init(_ bytes: InlineArray<12, UInt8>) {
		self.bytes = bytes
	}

	init() {
		var random = SystemRandomNumberGenerator()
		bytes = InlineArray { _ in UInt8.random(in: .min ... .max, using: &random) }
	}

	static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		for i in 0..<12 where lhs.bytes[i] != rhs.bytes[i] { return false }
		return true
	}

	func hash(into hasher: inout Hasher) {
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
