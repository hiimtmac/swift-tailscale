// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// NaCl box's HSalsa20 key derivation over a raw X25519 result. Agreement and
/// protocol-specific key purposes remain with Keys and the calling adapter.
package enum SalsaBox {
	package static func nonce() -> InlineArray<24, UInt8> {
		var generator = SystemRandomNumberGenerator()
		// Three full-width draws from the platform CSPRNG; nonce bytes are public.
		let words = InlineArray<3, UInt64> { _ in generator.next() }
		return InlineArray { UInt8(truncatingIfNeeded: words[$0 / 8] >> (8 * ($0 % 8))) }
	}

	package static func seal(
		_ message: Span<UInt8>,
		sharedSecret: Span<UInt8>,
		nonce: InlineArray<24, UInt8>
	) -> [UInt8] {
		let zero = InlineArray<16, UInt8>(repeating: 0)
		var key = InlineArray<32, UInt8>(repeating: 0)
		defer { NaClScratch.clear(key.mutableSpan) }
		Salsa20.derive(key: sharedSecret, input: zero.span, into: &key)
		return XSalsa20Poly1305.seal(message, key: key.span, nonce: nonce)
	}

	package static func open(
		_ box: Span<UInt8>,
		sharedSecret: Span<UInt8>,
		nonce: InlineArray<24, UInt8>
	) throws(AEADError) -> [UInt8] {
		let zero = InlineArray<16, UInt8>(repeating: 0)
		var key = InlineArray<32, UInt8>(repeating: 0)
		defer { NaClScratch.clear(key.mutableSpan) }
		Salsa20.derive(key: sharedSecret, input: zero.span, into: &key)
		return try XSalsa20Poly1305.open(box, key: key.span, nonce: nonce)
	}
}
