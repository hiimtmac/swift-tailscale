// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// HChaCha20 follows draft-irtf-cfrg-xchacha section 2.2.

/// WireGuard cookie sealing and opening. Derives a subkey with HChaCha20, then
/// uses the native AEAD adapter. ts_tunnel only opens cookies; sealing
/// serves the endpoint's under-load cookie replies (Tunnel W8, after wireguard-go).
package enum XChaCha20Poly1305 {
	package static func open(
		key: InlineArray<32, UInt8>,
		nonce: InlineArray<24, UInt8>,
		authenticating aad: Span<UInt8>,
		inPlace message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) {
		let subkey = hChaCha20(key: key, nonce: nonce.span.extracting(..<16))
		let cipher = ChaCha20Poly1305(key: subkey)
		// ChaCha20 nonce: four zero bytes, then the last eight bytes of the 24-byte nonce.
		let shortNonce = InlineArray<12, UInt8> { $0 < 4 ? 0 : nonce[12 + $0] }
		try cipher.open(nonce: shortNonce, authenticating: aad, inPlace: &message, tag: tag)
	}

	/// Encrypts `message` in place and returns the detached tag.
	package static func seal(
		key: InlineArray<32, UInt8>,
		nonce: InlineArray<24, UInt8>,
		authenticating aad: Span<UInt8>,
		inPlace message: inout MutableSpan<UInt8>
	) throws(AEADError) -> InlineArray<16, UInt8> {
		let subkey = hChaCha20(key: key, nonce: nonce.span.extracting(..<16))
		let cipher = ChaCha20Poly1305(key: subkey)
		let shortNonce = InlineArray<12, UInt8> { $0 < 4 ? 0 : nonce[12 + $0] }
		return try cipher.seal(nonce: shortNonce, authenticating: aad, inPlace: &message)
	}

	private static func hChaCha20(
		key: InlineArray<32, UInt8>,
		nonce: Span<UInt8>
	) -> InlineArray<
		32, UInt8
	> {
		var words = InlineArray<16, UInt32>(repeating: 0)
		// "expand 32-byte k" as little-endian words.
		words[0] = 0x6170_7865
		words[1] = 0x3320_646e
		words[2] = 0x7962_2d32
		words[3] = 0x6b20_6574
		for i in 0..<8 {
			words[4 + i] = key.span.bytes.load(fromByteOffset: 4 * i, as: UInt32.self).littleEndian
		}
		for i in 0..<4 {
			words[12 + i] = nonce.bytes.load(fromByteOffset: 4 * i, as: UInt32.self).littleEndian
		}
		for _ in 0..<10 {
			quarterRound(&words, 0, 4, 8, 12)
			quarterRound(&words, 1, 5, 9, 13)
			quarterRound(&words, 2, 6, 10, 14)
			quarterRound(&words, 3, 7, 11, 15)
			quarterRound(&words, 0, 5, 10, 15)
			quarterRound(&words, 1, 6, 11, 12)
			quarterRound(&words, 2, 7, 8, 13)
			quarterRound(&words, 3, 4, 9, 14)
		}
		return InlineArray { i in
			let word = i < 16 ? words[i / 4] : words[8 + i / 4]
			return UInt8(truncatingIfNeeded: word >> (8 * (i % 4)))
		}
	}

	private static func quarterRound(
		_ words: inout InlineArray<16, UInt32>,
		_ ai: Int,
		_ bi: Int,
		_ ci: Int,
		_ di: Int
	) {
		var a = words[ai]
		var b = words[bi]
		var c = words[ci]
		var d = words[di]
		a = a &+ b
		d = rotate(d ^ a, by: 16)
		c = c &+ d
		b = rotate(b ^ c, by: 12)
		a = a &+ b
		d = rotate(d ^ a, by: 8)
		c = c &+ d
		b = rotate(b ^ c, by: 7)
		words[ai] = a
		words[bi] = b
		words[ci] = c
		words[di] = d
	}

	private static func rotate(
		_ value: UInt32,
		by count: Int
	) -> UInt32 {
		(value << count) | (value >> (32 - count))
	}
}
