// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RFC 2104 HMAC using the BLAKE2s-256 required by tailscale-rs v0.7.1.

/// Incremental HMAC-BLAKE2s-256. This is not BLAKE2s's native keyed mode.
/// State is single-owner, but neither it nor returned bytes promise secure erasure.
package struct HMACBlake2s256: ~Copyable, Sendable {
	private var inner: Blake2s256
	private let outerPad: InlineArray<64, UInt8>

	package init(key: Span<UInt8>) {
		var pad = InlineArray<64, UInt8>(repeating: 0)
		if key.count > 64 {
			let digest = Blake2s256.hash(key)
			for i in 0..<32 { pad[i] = digest[i] }
		} else {
			for i in 0..<key.count { pad[i] = key[i] }
		}
		for i in 0..<64 { pad[i] ^= 0x36 }
		inner = Blake2s256()
		inner.update(pad.span)
		// Reuse the local block: remove ipad, then apply opad.
		for i in 0..<64 { pad[i] ^= 0x36 ^ 0x5c }
		outerPad = pad
	}

	/// Input is borrowed for this call; the hasher owns any pending bytes.
	package mutating func update(_ input: Span<UInt8>) {
		inner.update(input)
	}

	package consuming func finalize() -> InlineArray<32, UInt8> {
		let digest = inner.finalize()
		var outer = Blake2s256()
		outer.update(outerPad.span)
		outer.update(digest.span)
		return outer.finalize()
	}

	package static func authenticate(
		_ input: Span<UInt8>,
		key: Span<UInt8>
	) -> InlineArray<32, UInt8> {
		var hmac = Self(key: key)
		hmac.update(input)
		return hmac.finalize()
	}
}
