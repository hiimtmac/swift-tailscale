// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import CryptoPrimitives
import Testing

@Suite("CryptoPrimitives::ChaCha20Poly1305")
struct ChaCha20Poly1305Tests {
	@Test(
		"sliced_buffers_remain_unchanged_on_rejection_across_scratch_sizes",
		arguments: [0, 1, 63, 64, 65, 1023, 1024, 1025, 4096, 65536]
	)
	func failureAtomicity(count: Int) throws {
		let cipher = ChaCha20Poly1305(key: InlineArray { UInt8($0) })
		let nonce = InlineArray<12, UInt8> { UInt8(truncatingIfNeeded: count >> (($0 % 4) * 8)) }
		let aad = InlineArray<65, UInt8>(repeating: 7)
		var buffer = [UInt8](repeating: 0xa5, count: count + 2)
		let original = buffer
		let tag = try { () throws(AEADError) -> InlineArray<16, UInt8> in
			var bytes = buffer.mutableSpan
			var message = bytes._mutatingExtracting(1..<(count + 1))
			return try cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &message)
		}()
		#expect(buffer.first == 0xa5 && buffer.last == 0xa5)
		let ciphertext = buffer
		var invalidTag = tag
		invalidTag[15] ^= 1
		do {
			var bytes = buffer.mutableSpan
			var message = bytes._mutatingExtracting(1..<(count + 1))
			try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &message, tag: invalidTag)
			Issue.record("invalid tag accepted")
		} catch {
			#expect(error == .authenticationFailed)
		}
		#expect(buffer == ciphertext)
		do {
			var bytes = buffer.mutableSpan
			var message = bytes._mutatingExtracting(1..<(count + 1))
			try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &message, tag: tag)
		}
		#expect(buffer == original)
	}

	@Test(
		"reused_scratch_matches_scoped_scratch_and_is_erased_after_rejection",
		arguments: [0, 1, 64, 1025, 4096]
	)
	func reusedScratch(count: Int) throws {
		let cipher = ChaCha20Poly1305(key: InlineArray { UInt8($0) })
		let nonce = InlineArray<12, UInt8>(repeating: 3)
		var scratch = UniqueArray<UInt8>()
		var scoped = (0..<count).map { UInt8(truncatingIfNeeded: $0) }
		var reused = scoped
		let original = scoped
		let tags = try { () throws(AEADError) -> (InlineArray<16, UInt8>, InlineArray<16, UInt8>) in
			var first = scoped.mutableSpan
			var second = reused.mutableSpan
			return try (
				cipher.seal(nonce: nonce, authenticating: Span(), inPlace: &first),
				cipher.seal(nonce: nonce, authenticating: Span(), inPlace: &second, reusing: &scratch)
			)
		}()
		#expect(reused == scoped)
		#expect((0..<16).allSatisfy { tags.0[$0] == tags.1[$0] })
		let emptiedAfterSeal = scratch.isEmpty
		#expect(emptiedAfterSeal)
		var invalidTag = tags.1
		invalidTag[0] ^= 1
		do {
			var message = reused.mutableSpan
			try cipher.open(
				nonce: nonce,
				authenticating: Span(),
				inPlace: &message,
				tag: invalidTag,
				reusing: &scratch
			)
			Issue.record("invalid tag accepted")
		} catch {
			#expect(error == .authenticationFailed)
		}
		#expect(reused == scoped)
		let emptiedAfterRejection = scratch.isEmpty
		#expect(emptiedAfterRejection)
		do {
			var message = reused.mutableSpan
			try cipher.open(nonce: nonce, authenticating: Span(), inPlace: &message, tag: tags.1, reusing: &scratch)
		}
		#expect(reused == original)
	}

	@Test("RFC8439_section_2_8_2_detached_seal_and_open")
	func vector() throws {
		let cipher = ChaCha20Poly1305(key: ChaCha20Poly1305Tests.aeadBytes(RFC8439.key))
		let nonce: InlineArray<12, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.nonce)
		let aad: InlineArray<12, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.aad)
		var buffer = Array(RFC8439.plaintext.utf8)
		let tag = try { () throws(AEADError) -> InlineArray<16, UInt8> in
			var span = buffer.mutableSpan
			return try cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &span)
		}()
		#expect(cryptoHex(buffer.span) == RFC8439.ciphertext)
		#expect(cryptoHex(tag.span) == RFC8439.tag)
		do {
			var span = buffer.mutableSpan
			try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &span, tag: tag)
		}
		#expect(String(decoding: buffer, as: UTF8.self) == RFC8439.plaintext)
		#expect(cipher.description == "ChaCha20Poly1305([redacted])")
	}

	@Test("cipher_owns_key_snapshot_after_import")
	func keySnapshot() throws {
		var raw: InlineArray<32, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.key)
		let cipher = ChaCha20Poly1305(key: raw)
		for i in 0..<32 { raw[i] ^= 255 }
		let nonce: InlineArray<12, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.nonce)
		let aad: InlineArray<12, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.aad)
		var message: InlineArray<114, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.ciphertext)
		let tag: InlineArray<16, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.tag)
		do {
			var bytes = message.mutableSpan
			try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &bytes, tag: tag)
		}
		let expected = Array(RFC8439.plaintext.utf8)
		for i in 0..<114 { #expect(message[i] == expected[i]) }
	}

	@Test("authentication_rejects_every_modified_ciphertext_tag_nonce_AAD_and_wrong_key")
	func tampering() throws {
		let cipher = ChaCha20Poly1305(key: ChaCha20Poly1305Tests.aeadBytes(RFC8439.key))
		let nonce: InlineArray<12, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.nonce)
		let aad: InlineArray<12, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.aad)
		let tag: InlineArray<16, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.tag)
		let ciphertext: InlineArray<114, UInt8> = ChaCha20Poly1305Tests.aeadBytes(RFC8439.ciphertext)
		for offset in 0..<(114 + 16 + 12 + 12 + 1) {
			var message = ciphertext
			var alteredTag = tag
			var alteredNonce = nonce
			var alteredAAD = aad
			if offset < 114 {
				message[offset] ^= 1
			} else if offset < 130 {
				alteredTag[offset - 114] ^= 1
			} else if offset < 142 {
				alteredNonce[offset - 130] ^= 1
			} else if offset < 154 {
				alteredAAD[offset - 142] ^= 1
			}
			let before = message
			do {
				var span = message.mutableSpan
				if offset == 154 {
					let wrong = ChaCha20Poly1305(key: InlineArray(repeating: 0))
					try wrong.open(
						nonce: alteredNonce,
						authenticating: alteredAAD.span,
						inPlace: &span,
						tag: alteredTag
					)
				} else {
					try cipher.open(
						nonce: alteredNonce,
						authenticating: alteredAAD.span,
						inPlace: &span,
						tag: alteredTag
					)
				}
				Issue.record("tampering accepted")
			} catch {
				#expect(error == .authenticationFailed)
			}
			#expect(cryptoHex(message.span) == cryptoHex(before.span))
		}
	}

	@Test("RustCrypto_differential_empty_AAD_and_block_boundaries")
	func differential() throws {
		let cipher = ChaCha20Poly1305(key: InlineArray { UInt8($0) })
		for fixture in NativeAEADVectors.cases {
			let nonce = InlineArray<12, UInt8> {
				UInt8(truncatingIfNeeded: (fixture.count + fixture.aadCount) >> (($0 % 4) * 8))
			}
			let aad = (0..<fixture.aadCount).map { UInt8(truncatingIfNeeded: $0 * 7) }
			var message = (0..<fixture.count).map { UInt8(truncatingIfNeeded: $0 * 31 + 19) }
			let expected = message
			let tag = try { () throws(AEADError) -> InlineArray<16, UInt8> in
				var span = message.mutableSpan
				return try cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &span)
			}()
			#expect(cryptoHex(message.span) == fixture.ciphertext)
			#expect(cryptoHex(tag.span) == fixture.tag)
			do {
				var span = message.mutableSpan
				try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &span, tag: tag)
			}
			#expect(message == expected)
		}
	}

	@Test("empty_and_block_boundary_messages_with_sliced_output")
	func boundaries() throws {
		let cipher = ChaCha20Poly1305(key: InlineArray { UInt8($0) })
		let aad = InlineArray<32, UInt8>(repeating: 7)
		for count in [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1280] {
			var buffer = [UInt8](repeating: 0xa5, count: count + 2)
			let nonce = InlineArray<12, UInt8> { UInt8(truncatingIfNeeded: count >> (($0 % 4) * 8)) }
			let tag = try { () throws(AEADError) -> InlineArray<16, UInt8> in
				var storage = buffer.mutableSpan
				var payload = storage._mutatingExtracting(1..<(count + 1))
				return try cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &payload)
			}()
			#expect(buffer[0] == 0xa5 && buffer[count + 1] == 0xa5)
			do {
				var storage = buffer.mutableSpan
				var payload = storage._mutatingExtracting(1..<(count + 1))
				try cipher.open(nonce: nonce, authenticating: aad.span, inPlace: &payload, tag: tag)
			}
			#expect(buffer.allSatisfy { $0 == 0xa5 })
		}
	}
}

extension ChaCha20Poly1305Tests {
	fileprivate static func aeadBytes<let count: Int>(_ hex: String) -> InlineArray<count, UInt8> {
		let utf8 = Array(hex.utf8)
		precondition(utf8.count == count * 2)
		return InlineArray { i in
			UInt8(String(decoding: utf8[(i * 2)..<(i * 2 + 2)], as: UTF8.self), radix: 16)!
		}
	}
}
