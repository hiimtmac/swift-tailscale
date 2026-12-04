// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Native adapter for ML-KEM-768 (FIPS 203), the KEM of the hybrid WireGuard
// handshake in tailscale/wireguard-go device/noise-protocol.go (crypto/mlkem).

import Crypto
import PlatformFoundation

package enum MLKEMError: Error, Equatable {
	case keyGenerationFailed
	case invalidEncapsulationKey
	case encapsulationFailed
	case invalidCiphertext
}

/// An ephemeral ML-KEM-768 decapsulation key, owned by one handshake attempt.
/// The native key holds the secret; this owner is never copied.
package struct MLKEMDecapsulationKey: ~Copyable, Sendable {
	/// FIPS 203 sizes, as Go's `mlkem.EncapsulationKeySize768` and `CiphertextSize768`.
	package static var encapsulationKeySize: Int { 1184 }
	package static var ciphertextSize: Int { 1088 }

	private let key: MLKEM768.PrivateKey

	package init() throws(MLKEMError) {
		do { key = try MLKEM768.PrivateKey() } catch { throw .keyGenerationFailed }
	}

	/// The 64-byte FIPS 203 seed d ‖ z, as Go's `NewDecapsulationKey768`.
	/// Deterministic keys are for reference fixtures only.
	package init(seed: Span<UInt8>) throws(MLKEMError) {
		guard seed.count == 64 else { throw .keyGenerationFailed }
		var bytes = Apple26CryptoBytes.array(seed)
		defer { NaClScratch.clear(bytes.mutableSpan) }
		do { key = try MLKEM768.PrivateKey(seedRepresentation: bytes, publicKey: nil) } catch {
			throw .keyGenerationFailed
		}
	}

	/// Writes the 1,184-byte encapsulation key.
	package func writeEncapsulationKey(to output: inout MutableSpan<UInt8>) {
		precondition(output.count == Self.encapsulationKeySize)
		key.publicKey.rawRepresentation.withBytes { (raw: RawSpan) in
			let bytes = Span<UInt8>(viewing: raw)
			precondition(bytes.count == Self.encapsulationKeySize)
			for index in output.indices { output[index] = bytes[index] }
		}
	}

	/// The shared secret for a 1,088-byte ciphertext. ML-KEM decapsulation
	/// rejects implicitly: a wrong ciphertext yields an unrelated secret.
	package func decapsulate(_ ciphertext: Span<UInt8>) throws(MLKEMError) -> MLKEMSharedSecret {
		guard ciphertext.count == Self.ciphertextSize else { throw .invalidCiphertext }
		do {
			return try MLKEMSharedSecret(key.decapsulate(Apple26CryptoBytes.array(ciphertext)))
		} catch {
			throw .invalidCiphertext
		}
	}

	package var description: String { "MLKEMDecapsulationKey([redacted])" }
	package var debugDescription: String { description }
}

/// A peer's ML-KEM-768 encapsulation key, validated as FIPS 203 requires.
package struct MLKEMEncapsulationKey: Sendable {
	private let key: MLKEM768.PublicKey

	package init(_ bytes: Span<UInt8>) throws(MLKEMError) {
		guard bytes.count == MLKEMDecapsulationKey.encapsulationKeySize, Self.passesModulusCheck(bytes) else {
			throw .invalidEncapsulationKey
		}
		do { key = try MLKEM768.PublicKey(rawRepresentation: Apple26CryptoBytes.array(bytes)) } catch {
			throw .invalidEncapsulationKey
		}
	}

	/// FIPS 203 §7.2: every 12-bit coefficient of the encoded vector (all but the
	/// final 32-byte seed) is below q = 3329. Apple CryptoKit defers this check to
	/// `encapsulate()`; Go and BoringSSL reject the key itself.
	private static func passesModulusCheck(_ bytes: Span<UInt8>) -> Bool {
		var valid = true
		for offset in stride(from: 0, to: bytes.count - 32, by: 3) {
			let low = UInt16(bytes[offset]) | UInt16(bytes[offset + 1] & 0x0f) << 8
			let high = UInt16(bytes[offset + 1] >> 4) | UInt16(bytes[offset + 2]) << 4
			valid = valid && low < 3329 && high < 3329
		}
		return valid
	}

	/// A fresh shared secret, writing its 1,088-byte ciphertext to `ciphertext`.
	package func encapsulate(ciphertext: inout MutableSpan<UInt8>) throws(MLKEMError) -> MLKEMSharedSecret {
		precondition(ciphertext.count == MLKEMDecapsulationKey.ciphertextSize)
		let result: KEM.EncapsulationResult
		do { result = try key.encapsulate() } catch { throw .encapsulationFailed }
		result.encapsulated.withBytes { (raw: RawSpan) in
			let bytes = Span<UInt8>(viewing: raw)
			precondition(bytes.count == MLKEMDecapsulationKey.ciphertextSize)
			for index in ciphertext.indices { ciphertext[index] = bytes[index] }
		}
		return MLKEMSharedSecret(result.sharedSecret)
	}
}

/// A 32-byte ML-KEM shared secret. Linux Crypto erases its final owner.
package struct MLKEMSharedSecret: ~Copyable, Sendable {
	private let secret: SymmetricKey

	init(_ secret: SymmetricKey) {
		self.secret = secret
	}

	package func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		// Foundation's safe bridge requires a Copyable result; move it out after.
		var result: Result?
		try secret.withBytes { (raw: RawSpan) throws(E) in
			result = try body(Span(viewing: raw))
		}
		return result.take()!
	}

	package var description: String { "MLKEMSharedSecret([redacted])" }
	package var debugDescription: String { description }
}
