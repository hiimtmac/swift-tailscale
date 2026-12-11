// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// RFC 7693 keyed BLAKE2s with a 16-byte output, for WireGuard cookie MACs.
/// Supports the protocol's 16-byte cookie and 32-byte identity-derived keys.
/// Inline scratch does not promise secure erasure.
package enum Blake2s128MAC {
	package static func authenticate(
		_ message: Span<UInt8>,
		key: Span<UInt8>
	) -> InlineArray<
		16, UInt8
	> {
		var state = Blake2s256(macKey: key)
		state.update(message)
		let words = state.finalize()
		return InlineArray { words[$0] }
	}

	/// Scans all bytes without data-dependent early return. This source-level
	/// property alone is not a platform-wide constant-time guarantee.
	package static func verify(
		_ tag: Span<UInt8>,
		message: Span<UInt8>,
		key: Span<UInt8>
	) -> Bool {
		guard tag.count == 16 else { return false }
		let expected = authenticate(message, key: key)
		var difference: UInt8 = 0
		for i in 0..<16 { difference |= tag[i] ^ expected[i] }
		return difference == 0
	}
}
