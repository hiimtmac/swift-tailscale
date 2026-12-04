// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Testing

@Suite("HKDF-BLAKE2s-256")
struct HKDFBlake2sTests {
	@Test("noise-c::hashstate_check_hkdf_algorithm(BLAKE2s)")
	func publishedNoiseCase() throws(HKDFError) {
		let salt = [UInt8](repeating: 0xaa, count: 64)
		let input = [UInt8](repeating: 0x66, count: 128)
		let kdf = HKDFBlake2s256(salt: salt.span, inputKeyMaterial: input.span)
		var output = InlineArray<64, UInt8>(repeating: 0)
		var destination = output.mutableSpan
		try kdf.expand(into: &destination)
		#expect(cryptoHex(output.span) == noiseCHKDFOutput)
	}

	@Test("RustCrypto hkdf 0.12.4 differential vectors", arguments: hkdfBlake2sVectors)
	func referenceVectors(vector: HKDFBlake2sVector) throws(HKDFError) {
		let salt = (0..<vector.saltCount).map { UInt8(truncatingIfNeeded: $0 * 17 + 3) }
		let input = (0..<vector.inputCount).map { UInt8(truncatingIfNeeded: $0 * 31 + 7) }
		let info = (0..<vector.infoCount).map { UInt8(truncatingIfNeeded: $0 * 13 + 11) }
		let kdf = HKDFBlake2s256(salt: salt.span, inputKeyMaterial: input.span)
		var output = [UInt8](repeating: 0xe6, count: vector.outputCount)
		var destination = output.mutableSpan
		try kdf.expand(info: info.span, into: &destination)
		#expect(cryptoHex(output.span) == vector.hex)
	}

	@Test("Empty salt matches the RFC's default 32 zero bytes")
	func emptySalt() throws(HKDFError) {
		let zeroSalt = InlineArray<32, UInt8>(repeating: 0)
		let first = HKDFBlake2s256(inputKeyMaterial: Span<UInt8>())
		let second = HKDFBlake2s256(salt: zeroSalt.span, inputKeyMaterial: Span<UInt8>())
		var a = InlineArray<96, UInt8>(repeating: 0)
		var b = InlineArray<96, UInt8>(repeating: 0)
		var firstOutput = a.mutableSpan
		try first.expand(into: &firstOutput)
		var secondOutput = b.mutableSpan
		try second.expand(into: &secondOutput)
		#expect(cryptoHex(a.span) == cryptoHex(b.span))
	}

	@Test("Expansion prefixes, repeatability, and output slice bounds")
	func prefixes() throws(HKDFError) {
		var salt = [UInt8](repeating: 0xaa, count: 64)
		var input = [UInt8](repeating: 0x66, count: 128)
		let kdf = HKDFBlake2s256(salt: salt.span, inputKeyMaterial: input.span)
		salt[0] = 0
		input[0] = 0
		var longest = [UInt8](repeating: 0, count: 255 * 32)
		var longestOutput = longest.mutableSpan
		try kdf.expand(into: &longestOutput)
		#expect(cryptoHex(longest.span.extracting(..<64)) == noiseCHKDFOutput)
		#expect(cryptoHex(longest.span.extracting((254 * 32)...)) == noiseCHKDFFinalBlock)
		for count in [0, 1, 31, 32, 33, 63, 64, 65, 95, 96, 97, 8159, 8160] {
			var output = [UInt8](repeating: 0xe6, count: count + 2)
			var storage = output.mutableSpan
			var destination = storage._mutatingExtracting(1..<(count + 1))
			try kdf.expand(into: &destination)
			#expect(Array(output[1..<(count + 1)]) == Array(longest.prefix(count)))
			#expect(output.first == 0xe6 && output.last == 0xe6)
		}
	}

	@Test("Oversized output fails before writing", arguments: [8161, 90_000])
	func oversized(count: Int) {
		let kdf = HKDFBlake2s256(inputKeyMaterial: Span<UInt8>())
		var output = [UInt8](repeating: 0xe6, count: count)
		do {
			var destination = output.mutableSpan
			try kdf.expand(into: &destination)
			Issue.record("Oversized expansion unexpectedly succeeded")
		} catch {
			#expect(error == .outputTooLong)
		}
		#expect(output.allSatisfy { $0 == 0xe6 })
	}
}
