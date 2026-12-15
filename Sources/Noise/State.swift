// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
package import Keys

/// Unkeyed handshake state. Mixing DH consumes this owner and produces the
/// keyed typestate; an explicit clone supports a separately owned retry branch.
package struct State: ~Copyable, Sendable {
	private var hash: StateBytes
	private var chainingKey: StateBytes

	/// Matches ts_noise: always hash the name, including names <= 32 bytes.
	/// This is the machinery for IK/IKpsk2, not a general Noise initializer.
	package init(protocolName: Span<UInt8>) {
		let initial = Blake2s256.hash(protocolName)
		hash = StateBytes(initial)
		chainingKey = hash.clone()
	}

	private init(
		hash: consuming StateBytes,
		chainingKey: consuming StateBytes
	) {
		self.hash = hash
		self.chainingKey = chainingKey
	}

	/// Clones share immutable native storage. Replacing either branch's bytes
	/// preserves the other's snapshot; cleanup occurs after the final owner.
	package func clone() -> Self {
		Self(hash: hash.clone(), chainingKey: chainingKey.clone())
	}

	/// Hash h || first || second without assembling a temporary byte buffer.
	package mutating func mixHash(
		_ first: Span<UInt8>,
		_ second: Span<UInt8> = Span()
	) {
		var digest = hash.withBytes { bytes in
			var digest = Blake2s256()
			digest.update(bytes)
			return digest
		}
		digest.update(first)
		digest.update(second)
		hash = StateBytes(digest.finalize())
	}

	/// MixHash(ephemeral) + MixKey(ephemeral), for the PSK handshake variant.
	package mutating func mixHashAndKey<Purpose: KeyAgreementPurpose>(_ key: PublicKey<Purpose>) {
		let bytes = key.copyBytes()
		mixHash(bytes.span)
		let derived: InlineArray<32, UInt8> = derive(bytes.span)
		chainingKey = StateBytes(derived)
	}

	package consuming func mixDH<Purpose: KeyAgreementPurpose>(
		privateKey: borrowing PrivateKey<Purpose>,
		publicKey: PublicKey<Purpose>
	) throws(KeyAgreementError) -> StateWithAead {
		let shared = try privateKey.sharedSecret(with: publicKey)
		return mixDH(sharedSecret: shared)
	}

	/// MixKey of an agreement already computed, such as a cached static-static one.
	package consuming func mixDH(sharedSecret: borrowing SharedSecret) -> StateWithAead {
		let derived: InlineArray<64, UInt8> = sharedSecret.withBytes { derive($0) }
		chainingKey = StateBytes(InlineArray { derived[$0] })
		return StateWithAead(state: self, aead: ChaCha20Poly1305(key: InlineArray { derived[32 + $0] }))
	}

	package consuming func finish(role: Role) -> Session {
		let derived: InlineArray<64, UInt8> = derive(Span())
		return Session(
			initiatorToResponder: ChaCha20Poly1305(key: InlineArray { derived[$0] }),
			responderToInitiator: ChaCha20Poly1305(key: InlineArray { derived[32 + $0] }),
			role: role
		)
	}

	/// MixKey(secret) (WireGuard KDF1): the hybrid handshake's ML-KEM secret.
	package mutating func mixKey(_ secret: Span<UInt8>) {
		let derived: InlineArray<32, UInt8> = derive(secret)
		chainingKey = StateBytes(derived)
	}

	consuming func mixPSK(_ psk: InlineArray<32, UInt8>) -> StateWithAead {
		let derived: InlineArray<96, UInt8> = derive(psk.span)
		chainingKey = StateBytes(InlineArray { derived[$0] })
		mixHash(derived.span.extracting(32..<64))
		return StateWithAead(state: self, aead: ChaCha20Poly1305(key: InlineArray { derived[64 + $0] }))
	}

	func withHash<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		try hash.withBytes(body)
	}

	private func derive<let count: Int>(_ input: Span<UInt8>) -> InlineArray<count, UInt8> {
		precondition(count == 32 || count == 64 || count == 96)
		let kdf = chainingKey.withBytes { HKDFBlake2s256(salt: $0, inputKeyMaterial: input) }
		var output = InlineArray<count, UInt8>(repeating: 0)
		var destination = output.mutableSpan
		// These fixed sizes cannot exceed HKDF's 255-block limit.
		try! kdf.expand(into: &destination)
		return output
	}

	package var description: String { "State([redacted])" }
	package var debugDescription: String { description }
}
