// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Testing

@Suite("HMAC-BLAKE2s-256")
struct HMACBlake2sTests {
	@Test("RustCrypto hmac 0.12.1 differential vectors", arguments: hmacBlake2sVectors)
	func referenceVectors(vector: HMACBlake2sVector) {
		let key = (0..<vector.keyCount).map { UInt8(truncatingIfNeeded: $0 * 17 + 3) }
		let input = (0..<vector.inputCount).map { UInt8(truncatingIfNeeded: $0 * 31 + 7) }
		let digest = HMACBlake2s256.authenticate(input.span, key: key.span)
		#expect(cryptoHex(digest.span) == vector.hex)
	}

	@Test("Every split and empty update across block boundaries")
	func streaming() {
		for keyCount in [0, 32, 64, 65, 131] {
			let key = (0..<keyCount).map { UInt8(truncatingIfNeeded: $0 * 17 + 3) }
			for count in [0, 1, 63, 64, 65, 127, 128, 129] {
				let input = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 31 + 7) }
				let expected = hmacBlake2sVectors.first {
					$0.keyCount == keyCount && $0.inputCount == count
				}!.hex
				for split in 0...count {
					var hmac = HMACBlake2s256(key: key.span)
					hmac.update(input.span.extracting(..<split))
					hmac.update(Span<UInt8>())
					hmac.update(input.span.extracting(split...))
					let digest = hmac.finalize()
					#expect(cryptoHex(digest.span) == expected)
				}
			}
		}
	}

	@Test("Input and key are borrowed only during each call")
	func inputIndependence() {
		var key = [UInt8](repeating: 0xaa, count: 64)
		var input = [UInt8](repeating: 0x66, count: 128)
		var hmac = HMACBlake2s256(key: key.span)
		key[0] = 0
		hmac.update(input.span)
		input[0] = 0
		let digest = hmac.finalize()
		#expect(cryptoHex(digest.span) == noiseCHKDFExtract)
	}
}
