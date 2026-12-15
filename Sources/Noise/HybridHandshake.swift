// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale-rs has no hybrid handshake.
import CryptoPrimitives
package import Keys

/// Layout of the Noise part of hybrid WireGuard handshake messages. IKpsk2's
/// fields are kept; the initiation adds an encrypted ML-KEM-768 encapsulation
/// key after the ephemeral key, and the response adds an encrypted ML-KEM
/// ciphertext before the empty payload.
package enum HybridHandshake {
	static let protocolName = Array("Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s".utf8)

	/// Ephemeral, sealed KEM key, sealed static key and the payload's tag.
	package static var initiationOverhead: Int { payloadStart + 16 }
	/// Ephemeral, sealed KEM ciphertext and the empty payload's tag.
	package static var responseSize: Int { ciphertextEnd + 16 + 16 }

	static var kemKeyEnd: Int { 32 + MLKEMDecapsulationKey.encapsulationKeySize }
	static var staticStart: Int { kemKeyEnd + 16 }
	static var payloadStart: Int { staticStart + 48 }
	static var ciphertextEnd: Int { 32 + MLKEMDecapsulationKey.ciphertextSize }

	static func initialState<Purpose: KeyAgreementPurpose>(
		prologue: Span<UInt8>,
		responder: PublicKey<Purpose>,
		ephemeral: PublicKey<Purpose>
	) -> State {
		var state = State(protocolName: protocolName.span)
		state.mixHash(prologue)
		state.mixHash(responder.copyBytes().span)
		state.mixHashAndKey(ephemeral)
		return state
	}
}

/// A sent hybrid initiation waiting for a response. As with ``SentHandshake``,
/// failure preserves the pending secrets and success destroys them.
package struct HybridSentHandshake<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	// package: Swift Build's Darwin prelink localizes internal type descriptors that
	// release cross-module optimization references; `package` keeps them linkable.
	package struct Pending: ~Copyable, Sendable {
		let state: State
		let ephemeralKey: PrivateKey<Purpose>
		let kemKey: MLKEMDecapsulationKey
	}

	private var pending: Pending?

	/// Writes exactly `HybridHandshake.initiationOverhead + payload.count` bytes,
	/// with a fresh ephemeral key and ML-KEM key pair.
	package init(
		staticKey: borrowing PrivateKey<Purpose>,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		let staticSecret = try staticKey.handshakeSecret(with: peerStaticKey)
		try self.init(
			staticKey: staticKey,
			staticSecret: staticSecret,
			peerStaticKey: peerStaticKey,
			prologue: prologue,
			payload: payload,
			output: &output
		)
	}

	/// As ``init(staticKey:peerStaticKey:prologue:payload:output:)``, with the
	/// static-static agreement from `staticKey.handshakeSecret(with: peerStaticKey)`.
	package init(
		staticKey: borrowing PrivateKey<Purpose>,
		staticSecret: borrowing SharedSecret,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		let kemKey: MLKEMDecapsulationKey
		do { kemKey = try MLKEMDecapsulationKey() } catch { throw .invalidKEM }
		try self.init(
			staticKey: staticKey,
			staticSecret: staticSecret,
			ephemeralKey: PrivateKey<Purpose>(),
			kemKey: kemKey,
			peerStaticKey: peerStaticKey,
			prologue: prologue,
			payload: payload,
			output: &output
		)
	}

	// Deterministic key injection for @testable reference fixtures only.
	init(
		staticKey: borrowing PrivateKey<Purpose>,
		ephemeralKey: consuming PrivateKey<Purpose>,
		kemKey: consuming MLKEMDecapsulationKey,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		guard output.count == HybridHandshake.initiationOverhead + payload.count else {
			throw .invalidPacketSize
		}
		let staticSecret = try staticKey.handshakeSecret(with: peerStaticKey)
		try self.init(
			staticKey: staticKey,
			staticSecret: staticSecret,
			ephemeralKey: ephemeralKey,
			kemKey: kemKey,
			peerStaticKey: peerStaticKey,
			prologue: prologue,
			payload: payload,
			output: &output
		)
	}

	init(
		staticKey: borrowing PrivateKey<Purpose>,
		staticSecret: borrowing SharedSecret,
		ephemeralKey: consuming PrivateKey<Purpose>,
		kemKey: consuming MLKEMDecapsulationKey,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		guard output.count == HybridHandshake.initiationOverhead + payload.count else {
			throw .invalidPacketSize
		}
		let kemKeyEnd = HybridHandshake.kemKeyEnd
		let staticStart = HybridHandshake.staticStart
		let payloadStart = HybridHandshake.payloadStart
		let ephemeralPublicKey = ephemeralKey.publicKey
		let ephemeral = ephemeralPublicKey.copyBytes()
		let identity = staticKey.publicKey.copyBytes()
		for i in 0..<32 {
			output[i] = ephemeral[i]
			output[staticStart + i] = identity[i]
		}
		do {
			var kemBytes = output._mutatingExtracting(32..<kemKeyEnd)
			kemKey.writeEncapsulationKey(to: &kemBytes)
		}
		for i in payload.indices { output[payloadStart + i] = payload[i] }
		var state = HybridHandshake.initialState(
			prologue: prologue,
			responder: peerStaticKey,
			ephemeral: ephemeralPublicKey
		)
		var tag = InlineArray<16, UInt8>(repeating: 0)
		let second: StateWithSecondNonce
		do {
			var kemBytes = output._mutatingExtracting(32..<kemKeyEnd)
			second = try state.handshakeDH(ephemeralKey, peerStaticKey)
				.handshakeSealKeepingKey(&kemBytes, tag: &tag)
		}
		for i in 0..<16 { output[kemKeyEnd + i] = tag[i] }
		do {
			var identityBytes = output._mutatingExtracting(staticStart..<(staticStart + 32))
			state = try second.handshakeSeal(&identityBytes, tag: &tag)
		}
		for i in 0..<16 { output[staticStart + 32 + i] = tag[i] }
		do {
			var payloadBytes = output._mutatingExtracting(payloadStart..<(payloadStart + payload.count))
			state = try state.mixDH(sharedSecret: staticSecret).handshakeSeal(&payloadBytes, tag: &tag)
		}
		for i in 0..<16 { output[payloadStart + payload.count + i] = tag[i] }
		pending = Pending(state: state, ephemeralKey: ephemeralKey, kemKey: kemKey)
	}

	/// Reads exactly `HybridHandshake.responseSize` bytes without modifying the
	/// response. Every thrown error leaves this handshake retryable.
	package mutating func finish(
		packet: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>,
		psk: InlineArray<32, UInt8>
	) throws(HandshakeError) -> Session {
		let session: Session
		switch pending {
		case .none: throw .alreadyFinished
		case .some(let pending):
			guard packet.count == HybridHandshake.responseSize else { throw .invalidPacketSize }
			let ciphertextEnd = HybridHandshake.ciphertextEnd
			let peer = PublicKey<Purpose>(bytes: InlineArray { packet[$0] })
			var attempt = pending.state.clone()
			attempt.mixHashAndKey(peer)
			// Open a copy: the caller's response stays unchanged.
			var ciphertext = Array(repeating: UInt8(0), count: ciphertextEnd - 32)
			for i in ciphertext.indices { ciphertext[i] = packet[32 + i] }
			let ciphertextTag = InlineArray<16, UInt8> { packet[ciphertextEnd + $0] }
			do {
				var bytes = ciphertext.mutableSpan
				attempt = try attempt.handshakeDH(pending.ephemeralKey, peer).handshakeOpen(&bytes, tag: ciphertextTag)
			}
			do {
				let secret = try pending.kemKey.decapsulate(ciphertext.span)
				secret.withBytes { attempt.mixKey($0) }
			} catch {
				throw .invalidKEM
			}
			let emptyTag = InlineArray<16, UInt8> { packet[ciphertextEnd + 16 + $0] }
			var empty = MutableSpan<UInt8>()
			session = try attempt.handshakeDH(staticKey, peer).mixPSK(psk)
				.handshakeOpen(&empty, tag: emptyTag).finish(role: .initiator)
		}
		pending = nil
		return session
	}

	package var description: String { "HybridSentHandshake([redacted])" }
	package var debugDescription: String { description }
}

/// An authenticated hybrid initiation ready for peer policy checks and one
/// response. As with ``ReceivedHandshake``, the payload has no replay protection.
package struct HybridReceivedHandshake<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	private var state: State
	private let peerEphemeralKey: PublicKey<Purpose>
	private let peerKEMKey: MLKEMEncapsulationKey
	package let peerStaticKey: PublicKey<Purpose>

	/// Requires exactly `HybridHandshake.initiationOverhead + payloadCount`
	/// bytes. On success the identity and payload are decrypted in place; on
	/// failure, discard the packet.
	package init(
		packet: inout MutableSpan<UInt8>,
		payloadCount: Int,
		prologue: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>
	) throws(HandshakeError) {
		let identity = try HybridInitiationIdentity(
			packet: &packet,
			payloadCount: payloadCount,
			prologue: prologue,
			staticKey: staticKey
		)
		let staticSecret = try staticKey.handshakeSecret(with: identity.peerStaticKey)
		self = try identity.authenticate(packet: &packet, staticSecret: staticSecret)
	}

	init(
		state: consuming State,
		peerEphemeralKey: PublicKey<Purpose>,
		peerKEMKey: consuming MLKEMEncapsulationKey,
		peerStaticKey: PublicKey<Purpose>
	) {
		self.state = state
		self.peerEphemeralKey = peerEphemeralKey
		self.peerKEMKey = peerKEMKey
		self.peerStaticKey = peerStaticKey
	}

	/// Writes exactly `HybridHandshake.responseSize` bytes, consuming the
	/// handshake even on failure.
	package consuming func finish(
		psk: InlineArray<32, UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) -> Session {
		try finish(ephemeralKey: PrivateKey<Purpose>(), psk: psk, output: &output)
	}

	consuming func finish(
		ephemeralKey: consuming PrivateKey<Purpose>,
		psk: InlineArray<32, UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) -> Session {
		guard output.count == HybridHandshake.responseSize else { throw .invalidPacketSize }
		let ciphertextEnd = HybridHandshake.ciphertextEnd
		let ephemeralPublicKey = ephemeralKey.publicKey
		let ephemeral = ephemeralPublicKey.copyBytes()
		for i in 0..<32 { output[i] = ephemeral[i] }
		state.mixHashAndKey(ephemeralPublicKey)
		let keyed = try state.handshakeDH(ephemeralKey, peerEphemeralKey)
		var tag = InlineArray<16, UInt8>(repeating: 0)
		let secret: MLKEMSharedSecret
		var next: State
		do {
			var ciphertext = output._mutatingExtracting(32..<ciphertextEnd)
			do { secret = try peerKEMKey.encapsulate(ciphertext: &ciphertext) } catch { throw .invalidKEM }
			next = try keyed.handshakeSeal(&ciphertext, tag: &tag)
		}
		for i in 0..<16 { output[ciphertextEnd + i] = tag[i] }
		secret.withBytes { next.mixKey($0) }
		var empty = MutableSpan<UInt8>()
		let finished = try next.handshakeDH(ephemeralKey, peerStaticKey).mixPSK(psk).handshakeSeal(&empty, tag: &tag)
		for i in 0..<16 { output[ciphertextEnd + 16 + i] = tag[i] }
		return finished.finish(role: .responder)
	}

	package var description: String { "HybridReceivedHandshake([redacted])" }
	package var debugDescription: String { description }
}

/// A hybrid initiation whose ML-KEM key and sender identity are decrypted but
/// whose payload is not yet authenticated, as ``InitiationIdentity``.
package struct HybridInitiationIdentity<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	private var state: State
	private let payloadCount: Int
	private let peerEphemeralKey: PublicKey<Purpose>
	private let peerKEMKey: MLKEMEncapsulationKey
	package let peerStaticKey: PublicKey<Purpose>

	/// Requires exactly `HybridHandshake.initiationOverhead + payloadCount`
	/// bytes, and decrypts the KEM key and identity in place.
	package init(
		packet: inout MutableSpan<UInt8>,
		payloadCount: Int,
		prologue: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>
	) throws(HandshakeError) {
		guard payloadCount >= 0, packet.count == HybridHandshake.initiationOverhead + payloadCount else {
			throw .invalidPacketSize
		}
		let kemKeyEnd = HybridHandshake.kemKeyEnd
		let staticStart = HybridHandshake.staticStart
		let peerEphemeralKey = PublicKey<Purpose>(bytes: InlineArray { packet[$0] })
		var state = HybridHandshake.initialState(
			prologue: prologue,
			responder: staticKey.publicKey,
			ephemeral: peerEphemeralKey
		)
		let second: StateWithSecondNonce
		do {
			let tag = InlineArray<16, UInt8> { packet[kemKeyEnd + $0] }
			var kemBytes = packet._mutatingExtracting(32..<kemKeyEnd)
			second = try state.handshakeDH(staticKey, peerEphemeralKey).handshakeOpenKeepingKey(&kemBytes, tag: tag)
		}
		// Validated as soon as it is decrypted, as Go's NewEncapsulationKey768.
		let peerKEMKey: MLKEMEncapsulationKey
		do { peerKEMKey = try MLKEMEncapsulationKey(packet.span.extracting(32..<kemKeyEnd)) } catch {
			throw .invalidKEM
		}
		do {
			let tag = InlineArray<16, UInt8> { packet[staticStart + 32 + $0] }
			var identity = packet._mutatingExtracting(staticStart..<(staticStart + 32))
			state = try second.handshakeOpen(&identity, tag: tag)
		}
		self.state = state
		self.payloadCount = payloadCount
		self.peerEphemeralKey = peerEphemeralKey
		self.peerKEMKey = peerKEMKey
		peerStaticKey = PublicKey<Purpose>(bytes: InlineArray { packet[staticStart + $0] })
	}

	/// Authenticates and decrypts the payload of the same packet. `staticSecret`
	/// must be this node's agreement with ``peerStaticKey``.
	package consuming func authenticate(
		packet: inout MutableSpan<UInt8>,
		staticSecret: borrowing SharedSecret
	) throws(HandshakeError) -> HybridReceivedHandshake<Purpose> {
		guard packet.count == HybridHandshake.initiationOverhead + payloadCount else { throw .invalidPacketSize }
		let payloadStart = HybridHandshake.payloadStart
		let opened: State
		do {
			let tag = InlineArray<16, UInt8> { packet[payloadStart + payloadCount + $0] }
			var payload = packet._mutatingExtracting(payloadStart..<(payloadStart + payloadCount))
			opened = try state.mixDH(sharedSecret: staticSecret).handshakeOpen(&payload, tag: tag)
		}
		return HybridReceivedHandshake(
			state: opened,
			peerEphemeralKey: peerEphemeralKey,
			peerKEMKey: peerKEMKey,
			peerStaticKey: peerStaticKey
		)
	}

	package var description: String { "HybridInitiationIdentity([redacted])" }
	package var debugDescription: String { description }
}
