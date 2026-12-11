// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import Testing

@testable import CryptoPrimitives

/// The Apple 26 runtime fallback must be byte-for-byte interchangeable with the
/// native in-place path that Linux and Apple 27+ runtimes select.
@Suite("CryptoPrimitives::ChaCha20Poly1305 Apple 26 fallback")
struct ChaCha20Poly1305Apple26Tests {
	@Test("fallback_seal_and_open_match_the_native_path", arguments: [0, 1, 64, 1025, 4096])
	func interchangeable(count: Int) throws {
		let cipher = ChaCha20Poly1305(key: InlineArray { UInt8($0 * 3) })
		let nonce = InlineArray<12, UInt8> { UInt8($0 + 1) }
		let aad = InlineArray<13, UInt8>(repeating: 9)
		let original = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 7) }
		var native = original
		var fallback = original
		let tags = try { () throws(AEADError) -> (InlineArray<16, UInt8>, InlineArray<16, UInt8>) in
			var first = native.mutableSpan
			var second = fallback.mutableSpan
			return try (
				cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &first),
				cipher.sealApple26(nonce: nonce, authenticating: aad.span, &second)
			)
		}()
		#expect(native == fallback)
		#expect((0..<16).allSatisfy { tags.0[$0] == tags.1[$0] })
		do {
			var bytes = fallback.mutableSpan
			try cipher.openApple26(nonce: nonce, authenticating: aad.span, &bytes, tag: tags.0)
		}
		#expect(fallback == original)
		do {
			var bytes = native.mutableSpan
			try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &bytes, tag: tags.1)
		}
		#expect(native == original)
	}

	@Test("fallback_open_rejects_a_forged_tag_without_publishing")
	func rejection() throws {
		let cipher = ChaCha20Poly1305(key: InlineArray(repeating: 4))
		let nonce = InlineArray<12, UInt8>(repeating: 2)
		var message = [UInt8](repeating: 0x5a, count: 100)
		var tag = try { () throws(AEADError) -> InlineArray<16, UInt8> in
			var bytes = message.mutableSpan
			return try cipher.sealApple26(nonce: nonce, authenticating: Span(), &bytes)
		}()
		let ciphertext = message
		tag[0] ^= 1
		#expect(throws: AEADError.authenticationFailed) {
			var bytes = message.mutableSpan
			try cipher.openApple26(nonce: nonce, authenticating: Span(), &bytes, tag: tag)
		}
		#expect(message == ciphertext)
	}

	@Test("fallback_key_bytes_import_the_same_key")
	func keyBytes() {
		let bytes = InlineArray<32, UInt8> { UInt8($0) }
		let native = SymmetricKey(inlineBytes: bytes)
		let copied = SymmetricKey(copyingInlineBytes: bytes)
		#expect(native == copied)
	}
}
