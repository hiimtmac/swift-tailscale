// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ML-KEM-768 adapter for the hybrid WireGuard handshake. Go's crypto/mlkem
// interop is covered by the TunnelTests hybrid reference fixtures.
import CryptoPrimitives
import Testing

@Suite("CryptoPrimitives::MLKEM768")
struct MLKEMTests {
	@Test("Encapsulation and decapsulation agree; the same seed gives the same key")
	func roundTrip() throws {
		let seed = [UInt8](repeating: 7, count: 64)
		let key = try MLKEMDecapsulationKey(seed: seed.span)
		let again = try MLKEMDecapsulationKey(seed: seed.span)
		var first = [UInt8](repeating: 0, count: MLKEMDecapsulationKey.encapsulationKeySize)
		var second = first
		do {
			var bytes = first.mutableSpan
			key.writeEncapsulationKey(to: &bytes)
		}
		do {
			var bytes = second.mutableSpan
			again.writeEncapsulationKey(to: &bytes)
		}
		#expect(first == second && first.contains { $0 != 0 })
		let peer = try MLKEMEncapsulationKey(first.span)
		var ciphertext = [UInt8](repeating: 0, count: MLKEMDecapsulationKey.ciphertextSize)
		let sent: [UInt8]
		do {
			var bytes = ciphertext.mutableSpan
			sent = try peer.encapsulate(ciphertext: &bytes).withBytes { secret in (0..<secret.count).map { secret[$0] }
			}
		}
		let received = try key.decapsulate(ciphertext.span).withBytes { secret in (0..<secret.count).map { secret[$0] }
		}
		#expect(sent.count == 32 && sent == received)
		// Implicit rejection: a modified ciphertext yields an unrelated secret.
		ciphertext[0] ^= 1
		let rejected = try key.decapsulate(ciphertext.span).withBytes { secret in (0..<secret.count).map { secret[$0] }
		}
		#expect(rejected != sent)
	}

	@Test("Wrong sizes and out-of-range encapsulation keys are rejected, as Go's crypto/mlkem does")
	func rejections() {
		#expect(throws: MLKEMError.keyGenerationFailed) {
			_ = try MLKEMDecapsulationKey(seed: [UInt8](repeating: 0, count: 63).span)
		}
		#expect(throws: MLKEMError.invalidEncapsulationKey) {
			_ = try MLKEMEncapsulationKey([UInt8](repeating: 0, count: 1183).span)
		}
		// Every 12-bit coefficient of 0xff bytes is 4095, at least the modulus 3329.
		#expect(throws: MLKEMError.invalidEncapsulationKey) {
			_ = try MLKEMEncapsulationKey([UInt8](repeating: 0xff, count: 1184).span)
		}
	}

	@Test("One coefficient equal to the modulus rejects the key itself, on every platform")
	func modulusBoundary() throws {
		let key = try MLKEMDecapsulationKey(seed: [UInt8](repeating: 7, count: 64).span)
		var valid = [UInt8](repeating: 0, count: MLKEMDecapsulationKey.encapsulationKeySize)
		do {
			var bytes = valid.mutableSpan
			key.writeEncapsulationKey(to: &bytes)
		}
		// The last coefficient is the high 12 bits of bytes 1149–1151.
		func withLastCoefficient(_ value: UInt16) -> [UInt8] {
			var bytes = valid
			bytes[1150] = bytes[1150] & 0x0f | UInt8(value & 0x0f) << 4
			bytes[1151] = UInt8(value >> 4)
			return bytes
		}
		#expect(throws: MLKEMError.invalidEncapsulationKey) {
			_ = try MLKEMEncapsulationKey(withLastCoefficient(3329).span)
		}
		_ = try MLKEMEncapsulationKey(withLastCoefficient(3328).span)
		// The trailing 32-byte seed ρ is not range-checked.
		for index in 1152..<1184 { valid[index] = 0xff }
		_ = try MLKEMEncapsulationKey(valid.span)
	}
}
