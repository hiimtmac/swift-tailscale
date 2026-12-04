// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from RustCrypto poly1305 0.8.0 tests.
import Testing

@testable import CryptoPrimitives

@Suite("poly1305::tests")
struct Poly1305Tests {
	@Test("test_nacl_vector")
	func nacl() {
		check(
			"eea6a7251c1e72916d11c2cb214d3c252539121d8e234e652d651fa4c8cff880",
			Array(salsaVector("SECRETBOX_CIPHERTEXT").dropFirst(16)),
			"f3ffc7703f9400e52a7dfb4b3d3305d9"
		)
	}

	@Test("donna_self_test1")
	func reduction() {
		check(
			"02" + String(repeating: "00", count: 31),
			[UInt8](repeating: 255, count: 16),
			"03000000000000000000000000000000"
		)
	}

	@Test("donna_self_test2")
	func lengths() {
		var tags: [UInt8] = []
		for i in 0..<256 {
			let key = [UInt8](repeating: UInt8(i), count: 32)
			let message = [UInt8](repeating: UInt8(i), count: i)
			let tag = Poly1305.authenticate(message.span, key: key.span)
			tags.append(contentsOf: (0..<16).map { tag[$0] })
		}
		check(
			"01020304050607fffefdfcfbfaf9ffffffffffffffffffffffffffff00000000",
			tags,
			"64afe2e8d6ad7bbdd287f97c44623d39"
		)
	}

	@Test("test_tls_vectors")
	func tls() {
		let key = Array("this is 32-byte key for Poly1305".utf8)
		let message = [UInt8](repeating: 0, count: 32)
		#expect(
			cryptoHex(Poly1305.authenticate(message.span, key: key.span).span)
				== "49ec78090e481ec6c26b33b91ccc0307"
		)
	}

	@Test("test_rfc7539_vector")
	func rfc() {
		check(
			"85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
			Array("Cryptographic Forum Research Group".utf8),
			"a8061dc1305136c6c22b8baf0c0127a9"
		)
	}

	@Test("padded_input")
	func padded() {
		check(
			"7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff",
			naclHex("50515253c0c1c2c3c4c5c6c700000000"),
			"ada56caa480fe6f5067039244a3d76ba"
		)
	}

	private func check(
		_ key: String,
		_ message: [UInt8],
		_ expected: String
	) {
		let key = naclHex(key)
		#expect(cryptoHex(Poly1305.authenticate(message.span, key: key.span).span) == expected)
	}
}
