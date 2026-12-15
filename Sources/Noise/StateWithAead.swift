// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import CryptoPrimitives
package import Keys

/// One keyed handshake operation. Consuming seal/open prevents reusing this
/// key with nonce zero; both success and failure end this owner's lifetime.
package struct StateWithAead: ~Copyable, Sendable {
	private var state: State
	private let aead: ChaCha20Poly1305

	init(
		state: consuming State,
		aead: consuming ChaCha20Poly1305
	) {
		self.state = state
		self.aead = aead
	}

	package consuming func mixDH<Purpose: KeyAgreementPurpose>(
		privateKey: borrowing PrivateKey<Purpose>,
		publicKey: PublicKey<Purpose>
	) throws(KeyAgreementError) -> StateWithAead {
		try state.mixDH(privateKey: privateKey, publicKey: publicKey)
	}

	package consuming func mixDH(sharedSecret: borrowing SharedSecret) -> StateWithAead {
		state.mixDH(sharedSecret: sharedSecret)
	}

	package consuming func mixPSK(_ psk: InlineArray<32, UInt8>) -> StateWithAead {
		state.mixPSK(psk)
	}

	package consuming func seal(
		inPlace message: inout MutableSpan<UInt8>,
		tag: inout InlineArray<16, UInt8>
	) throws(AEADError) -> State {
		tag = try state.withHash { (hash: Span<UInt8>) throws(AEADError) in
			try aead.seal(nonce: InlineArray(repeating: 0), authenticating: hash, inPlace: &message)
		}
		state.mixHash(message.span, tag.span)
		return state
	}

	package consuming func open(
		inPlace message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) -> State {
		// Hash ciphertext before successful opening overwrites it. A failed attempt
		// destroys both states; it cannot advance or return the transcript.
		var next = state.clone()
		next.mixHash(message.span, tag.span)
		try state.withHash { (hash: Span<UInt8>) throws(AEADError) in
			try aead.open(
				nonce: InlineArray(repeating: 0),
				authenticating: hash,
				inPlace: &message,
				tag: tag
			)
		}
		return next
	}

	/// Seal with nonce zero but keep the key for exactly one more message, which
	/// must use nonce one: the hybrid IKhfs initiation encrypts its ML-KEM key
	/// and then its static key under the same key, as wireguard-go does.
	package consuming func sealKeepingKey(
		inPlace message: inout MutableSpan<UInt8>,
		tag: inout InlineArray<16, UInt8>
	) throws(AEADError) -> StateWithSecondNonce {
		tag = try state.withHash { (hash: Span<UInt8>) throws(AEADError) in
			try aead.seal(nonce: InlineArray(repeating: 0), authenticating: hash, inPlace: &message)
		}
		state.mixHash(message.span, tag.span)
		return StateWithSecondNonce(state: state, aead: aead)
	}

	/// The opening counterpart of ``sealKeepingKey(inPlace:tag:)``.
	package consuming func openKeepingKey(
		inPlace message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) -> StateWithSecondNonce {
		var next = state.clone()
		next.mixHash(message.span, tag.span)
		try state.withHash { (hash: Span<UInt8>) throws(AEADError) in
			try aead.open(
				nonce: InlineArray(repeating: 0),
				authenticating: hash,
				inPlace: &message,
				tag: tag
			)
		}
		return StateWithSecondNonce(state: next, aead: aead)
	}

	package var description: String { "StateWithAead([redacted])" }
	package var debugDescription: String { description }
}

/// A handshake key already used once with nonce zero. Its one remaining
/// operation uses nonce one and ends the key's lifetime.
package struct StateWithSecondNonce: ~Copyable, Sendable {
	private var state: State
	private let aead: ChaCha20Poly1305

	/// Go's `OneNonce`: a little-endian counter of one after four zero bytes.
	private static var nonce: InlineArray<12, UInt8> { InlineArray { $0 == 4 ? 1 : 0 } }

	init(
		state: consuming State,
		aead: consuming ChaCha20Poly1305
	) {
		self.state = state
		self.aead = aead
	}

	package consuming func seal(
		inPlace message: inout MutableSpan<UInt8>,
		tag: inout InlineArray<16, UInt8>
	) throws(AEADError) -> State {
		tag = try state.withHash { (hash: Span<UInt8>) throws(AEADError) in
			try aead.seal(nonce: Self.nonce, authenticating: hash, inPlace: &message)
		}
		state.mixHash(message.span, tag.span)
		return state
	}

	package consuming func open(
		inPlace message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(AEADError) -> State {
		var next = state.clone()
		next.mixHash(message.span, tag.span)
		try state.withHash { (hash: Span<UInt8>) throws(AEADError) in
			try aead.open(nonce: Self.nonce, authenticating: hash, inPlace: &message, tag: tag)
		}
		return next
	}

	package var description: String { "StateWithSecondNonce([redacted])" }
	package var debugDescription: String { description }
}
