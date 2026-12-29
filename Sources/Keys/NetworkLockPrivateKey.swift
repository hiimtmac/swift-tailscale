// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation

/// Ed25519 seed owned by Crypto, with Go's explicit public half preserved.
/// Go imports any 64 bytes, including a public half inconsistent with the seed.
/// Retaining that nonsecret half preserves raw round-trips and Go's Public().
package struct NetworkLockPrivateKey: ~Copyable, Sendable, Equatable, PairedPrivateKey,
	ZeroizeOnDrop
{
	package typealias Purpose = NetworkLock
	package typealias RawBytes = InlineArray<64, UInt8>
	package static var textPrefix: String { NetworkLock.privatePrefix }
	private let storage: Curve25519.Signing.PrivateKey
	package let publicKey: NetworkLockPublicKey

	package init(text: String) throws(KeyParseError) {
		let bytes: RawBytes = try KeyText.parse(text, prefix: Self.textPrefix)
		do {
			try self.init(bytes: bytes)
		} catch {
			throw .invalidKeyMaterial
		}
	}

	package init(bytes: RawBytes) throws(KeyImportError) {
		let seed = InlineArray<32, UInt8> { bytes[$0] }
		do {
			storage = try .init(rawBytes: seed)
		} catch {
			throw .invalidKeyMaterial
		}
		publicKey = NetworkLockPublicKey(bytes: InlineArray { bytes[32 + $0] })
	}

	package init(seed: InlineArray<32, UInt8>) throws(KeyImportError) {
		do {
			storage = try .init(rawBytes: seed)
		} catch {
			throw .invalidKeyMaterial
		}
		let bytes = storage.publicKey.rawRepresentation
		publicKey = NetworkLockPublicKey(bytes: InlineArray { bytes[$0] })
	}

	package init() {
		storage = .init()
		let bytes = storage.publicKey.rawRepresentation
		publicKey = NetworkLockPublicKey(bytes: InlineArray { bytes[$0] })
	}

	private init(
		storage: Curve25519.Signing.PrivateKey,
		publicKey: NetworkLockPublicKey
	) {
		self.storage = storage
		self.publicKey = publicKey
	}

	/// Go's representation is seed || public. This is an explicit caller-owned copy.
	package func copyBytes() -> RawBytes {
		let seed = storage.rawRepresentation
		let publicBytes = publicKey.bytes
		return InlineArray { $0 < 32 ? seed[$0] : publicBytes[$0 - 32] }
	}

	/// The combined Go representation needs a small scoped copy; it cannot escape.
	/// As with all explicit exports, this temporary is outside Crypto's erasure contract.
	package func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		let bytes = copyBytes()
		return try body(bytes.span)
	}

	/// Signs with the seed. Go signs an inconsistent pair with a signature that
	/// nobody can verify; this refuses to.
	package func signature(for message: [UInt8]) throws(KeyImportError) -> [UInt8] {
		guard storage.publicKey.rawRepresentation.elementsEqual((0..<32).map { publicKey.bytes[$0] }) else {
			throw .invalidKeyMaterial
		}
		do {
			return try Array(storage.signature(for: message))
		} catch {
			throw .invalidKeyMaterial
		}
	}

	package func clone() -> Self {
		Self(storage: storage, publicKey: publicKey)
	}

	package var description: String { "nlpriv:[redacted]" }
	package var debugDescription: String { description }

	package static func == (
		lhs: borrowing Self,
		rhs: borrowing Self
	) -> Bool {
		guard lhs.publicKey == rhs.publicKey else { return false }
		let left = lhs.storage.rawRepresentation
		let right = rhs.storage.rawRepresentation
		return left == right
	}
}
