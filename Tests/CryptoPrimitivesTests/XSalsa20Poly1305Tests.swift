// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RustCrypto crypto_secretbox 0.1.1 tests, plus regressions.
import Testing

@testable import CryptoPrimitives

@Suite("crypto_secretbox::tests::xsalsa20poly1305")
struct XSalsa20Poly1305Tests {
	private var nonce: InlineArray<24, UInt8> {
		let bytes = salsaVector("SECRETBOX_NONCE")
		return InlineArray { bytes[$0] }
	}

	@Test("encrypt")
	func encrypt() {
		let key = salsaVector("SECRETBOX_KEY")
		let message = salsaVector("SECRETBOX_PLAINTEXT")
		#expect(
			XSalsa20Poly1305.seal(message.span, key: key.span, nonce: nonce)
				== salsaVector("SECRETBOX_CIPHERTEXT")
		)
	}

	@Test("decrypt")
	func decrypt() throws {
		let key = salsaVector("SECRETBOX_KEY")
		let box = salsaVector("SECRETBOX_CIPHERTEXT")
		#expect(
			try XSalsa20Poly1305.open(box.span, key: key.span, nonce: nonce)
				== salsaVector("SECRETBOX_PLAINTEXT")
		)
	}

	@Test("decrypt_modified")
	func decryptModified() {
		let key = salsaVector("SECRETBOX_KEY")
		var altered = salsaVector("SECRETBOX_CIPHERTEXT")
		altered[0] ^= 0xaa
		#expect(throws: AEADError.authenticationFailed) {
			try XSalsa20Poly1305.open(altered.span, key: key.span, nonce: nonce)
		}
	}

	@Test("empty, partial and multiple blocks; every tag bit and short box rejects")
	func boundaries() throws {
		let key = salsaVector("SECRETBOX_KEY")
		let nonce = InlineArray<24, UInt8>(repeating: 7)
		for count in [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 1500, 65536] {
			let message = (0..<count).map { UInt8(truncatingIfNeeded: $0) }
			let box = XSalsa20Poly1305.seal(message.span, key: key.span, nonce: nonce)
			#expect(box.count == count + 16)
			for alignment in 0..<8 {
				let padded = [UInt8](repeating: 42, count: alignment) + box
				#expect(
					try XSalsa20Poly1305.open(
						padded.span.extracting(alignment...),
						key: key.span,
						nonce: nonce
					) == message
				)
			}
			for i in 0..<16 {
				for bit in 0..<8 {
					var bad = box
					bad[i] ^= 1 << bit
					#expect(throws: AEADError.authenticationFailed) {
						try XSalsa20Poly1305.open(bad.span, key: key.span, nonce: nonce)
					}
				}
			}
		}
		for count in 0..<16 {
			let short = [UInt8](repeating: 0, count: count)
			#expect(throws: AEADError.authenticationFailed) {
				try XSalsa20Poly1305.open(short.span, key: key.span, nonce: nonce)
			}
		}
	}
}
