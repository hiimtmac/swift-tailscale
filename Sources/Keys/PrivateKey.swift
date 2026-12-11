// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation

/// A purpose-specific X25519 key. Explicit clones share immutable native storage.
package struct PrivateKey<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable, Equatable,
	PairedPrivateKey, ZeroizeOnDrop
{
	package typealias RawBytes = InlineArray<32, UInt8>
	package static var textPrefix: String { Purpose.privatePrefix }
	private let storage: Curve25519.KeyAgreement.PrivateKey

	/// Parse an explicit private-key encoding, preserving every imported byte.
	package init(text: String) throws(KeyParseError) {
		let bytes: RawBytes = try KeyText.parse(text, prefix: Self.textPrefix)
		do {
			try self.init(bytes: bytes)
		} catch {
			throw .invalidKeyMaterial
		}
	}

	/// Import all bytes unchanged.
	package init(bytes: RawBytes) throws(KeyImportError) {
		do {
			storage = try .init(rawBytes: bytes)
		} catch {
			throw .invalidKeyMaterial
		}
	}

	/// Generate a native random X25519 key, including Crypto's public-key cache.
	package init() {
		storage = .init()
	}

	private init(storage: Curve25519.KeyAgreement.PrivateKey) {
		self.storage = storage
	}

	package var publicKey: PublicKey<Purpose> {
		let bytes = storage.publicKey.rawRepresentation
		return PublicKey(bytes: InlineArray { bytes[$0] })
	}

	/// Purpose-checked X25519 agreement. Rejects low-order inputs like Go controlbase.
	package func sharedSecret(with peer: PublicKey<Purpose>) throws(KeyAgreementError) -> SharedSecret {
		do {
			let publicKey = try Curve25519.KeyAgreement.PublicKey(rawBytes: peer.copyBytes())
			let shared = try storage.sharedSecretFromKeyAgreement(with: publicKey)
			// swift-crypto 5.1.2 throws for low-order peers, but through 5.1.1 its
			// BoringSSL backend returned the all-zero result. Go's controlbase MixDH
			// rejects it; scan the complete fixed-size result either way.
			let nonzero = shared.withBytes { raw in
				var combined: UInt8 = 0
				let bytes = Span<UInt8>(viewing: raw)
				#if APPLE_26_SUBSTITUTES
					for index in bytes.indices { combined |= bytes[index] }
				#else
					for byte in bytes { combined |= byte }
				#endif
				return combined != 0
			}
			guard nonzero else { throw KeyAgreementError.invalidPublicKey }
			return SharedSecret(shared)
		} catch {
			throw .invalidPublicKey
		}
	}

	/// NaCl box deliberately accepts low-order points, matching Go's box.Precompute
	/// and Rust's SalsaBox. Never use this boundary for Control/Noise/WireGuard.
	/// Crypto 5.1.2 refuses low-order agreement on every backend; the checked method above is unchanged.
	/// See <doc:KeyAgreement#NaCl-low-order-X25519-acceptance>.
	package func sharedSecretForNaCl(with peer: PublicKey<Purpose>) throws(KeyAgreementError) -> SharedSecret {
		do {
			let publicKey = try Curve25519.KeyAgreement.PublicKey(rawBytes: peer.copyBytes())
			do {
				return try SharedSecret(storage.sharedSecretFromKeyAgreement(with: publicKey))
			} catch {
				// CryptoKit, and BoringSSL since swift-crypto 5.1.2, reject the all-zero
				// result that X25519 defines for low-order points. Supply that defined
				// result only for those encodings, so boxes match Go and Rust (`KeyAgreement.md`).
				guard peer.isLowOrderX25519 else { throw error }
				return .lowOrder
			}
		} catch {
			throw .invalidPublicKey
		}
	}

	/// Lend read-only native bytes for this call. Never return Crypto's mutable Data:
	/// its rawRepresentation can alias secret storage on the tested Linux toolchain.
	package func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		let bytes = storage.rawRepresentation
		return try body(bytes.span)
	}

	package func copyBytes() -> RawBytes {
		withBytes { bytes in InlineArray { bytes[$0] } }
	}

	package func clone() -> Self {
		Self(storage: storage)
	}

	package var description: String { "\(Purpose.privatePrefix):[redacted]" }
	package var debugDescription: String { description }

	/// Ordinary exact-byte equality, matching the reference; not a MAC comparison.
	package static func == (
		lhs: borrowing Self,
		rhs: borrowing Self
	) -> Bool {
		lhs.withBytes { left in
			rhs.withBytes { right in
				for i in 0..<32 where left[i] != right[i] { return false }
				return true
			}
		}
	}
}

package typealias DiscoPrivateKey = PrivateKey<Disco>
package typealias MachinePrivateKey = PrivateKey<Machine>
package typealias NodePrivateKey = PrivateKey<Node>
