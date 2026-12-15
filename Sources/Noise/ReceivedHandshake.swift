// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

/// An authenticated initiation ready for peer policy checks and one response.
/// Initiation payloads have no replay protection or forward secrecy; callers
/// must enforce their own policy before acting on the decrypted payload.
package struct ReceivedHandshake<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	private var state: State
	private let pattern: HandshakePattern
	private let peerEphemeralKey: PublicKey<Purpose>
	package let peerStaticKey: PublicKey<Purpose>

	/// Requires exactly 96 + payloadCount bytes (and zero payload for IK).
	/// On success, the identity at 32..<64 and payload at 80..<(80+payloadCount)
	/// are decrypted in place. On failure, discard the packet: an authenticated
	/// identity may already have been decrypted before payload authentication.
	package init(
		pattern: HandshakePattern,
		packet: inout MutableSpan<UInt8>,
		payloadCount: Int = 0,
		prologue: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>
	) throws(HandshakeError) {
		let identity = try InitiationIdentity(
			pattern: pattern,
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
		pattern: HandshakePattern,
		peerEphemeralKey: PublicKey<Purpose>,
		peerStaticKey: PublicKey<Purpose>
	) {
		self.state = state
		self.pattern = pattern
		self.peerEphemeralKey = peerEphemeralKey
		self.peerStaticKey = peerStaticKey
	}

	/// Writes exactly 48 bytes, consuming the handshake even on failure.
	/// Peer acceptance and PSK lookup belong before this operation.
	package consuming func finish(
		psk: InlineArray<32, UInt8>? = nil,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) -> Session {
		try finish(ephemeralKey: PrivateKey<Purpose>(), psk: psk, output: &output)
	}

	consuming func finish(
		ephemeralKey: consuming PrivateKey<Purpose>,
		psk: InlineArray<32, UInt8>? = nil,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) -> Session {
		guard output.count == HandshakePattern.responseSize else { throw .invalidPacketSize }
		try pattern.validatePSK(psk)
		let ephemeralPublicKey = ephemeralKey.publicKey
		let ephemeral = ephemeralPublicKey.copyBytes()
		for i in 0..<32 { output[i] = ephemeral[i] }
		pattern.mixEphemeral(ephemeralPublicKey, into: &state)
		var keyed = try state.handshakeDH(ephemeralKey, peerEphemeralKey)
			.handshakeDH(ephemeralKey, peerStaticKey)
		if let psk { keyed = keyed.mixPSK(psk) }
		var empty = MutableSpan<UInt8>()
		var tag = InlineArray<16, UInt8>(repeating: 0)
		let finished = try keyed.handshakeSeal(&empty, tag: &tag)
		for i in 0..<16 { output[32 + i] = tag[i] }
		return finished.finish(role: .responder)
	}

	package var description: String { "ReceivedHandshake([redacted])" }
	package var debugDescription: String { description }
}

/// An initiation whose sender identity is decrypted but whose payload is not
/// yet authenticated. The caller looks up the sender, then completes it with
/// that peer's static-static agreement, which can be computed once per peer.
/// Until ``authenticate(packet:staticSecret:)`` succeeds, the identity is
/// only the claim of someone who knows this node's public key.
package struct InitiationIdentity<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	private var state: State
	private let pattern: HandshakePattern
	private let payloadCount: Int
	private let peerEphemeralKey: PublicKey<Purpose>
	package let peerStaticKey: PublicKey<Purpose>

	/// Requires exactly 96 + payloadCount bytes (and zero payload for IK), and
	/// decrypts the identity at 32..<64 in place.
	package init(
		pattern: HandshakePattern,
		packet: inout MutableSpan<UInt8>,
		payloadCount: Int = 0,
		prologue: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>
	) throws(HandshakeError) {
		try pattern.validatePayload(count: payloadCount, packetCount: packet.count)
		let peerEphemeralKey = PublicKey<Purpose>(bytes: InlineArray { packet[$0] })
		var state = pattern.initialState(
			prologue: prologue,
			responder: staticKey.publicKey,
			ephemeral: peerEphemeralKey
		)
		let identityTag = InlineArray<16, UInt8> { packet[64 + $0] }
		do {
			var identity = packet._mutatingExtracting(32..<64)
			state = try state.handshakeDH(staticKey, peerEphemeralKey)
				.handshakeOpen(&identity, tag: identityTag)
		}
		self.state = state
		self.pattern = pattern
		self.payloadCount = payloadCount
		self.peerEphemeralKey = peerEphemeralKey
		peerStaticKey = PublicKey<Purpose>(bytes: InlineArray { packet[32 + $0] })
	}

	/// Authenticates the payload at 80..<(80+payloadCount) of the same packet
	/// and decrypts it in place. `staticSecret` must be this node's agreement
	/// with ``peerStaticKey``.
	package consuming func authenticate(
		packet: inout MutableSpan<UInt8>,
		staticSecret: borrowing SharedSecret
	) throws(HandshakeError) -> ReceivedHandshake<Purpose> {
		guard packet.count == HandshakePattern.initiationOverhead + payloadCount else { throw .invalidPacketSize }
		let payloadTag = InlineArray<16, UInt8> { packet[80 + payloadCount + $0] }
		let opened: State
		do {
			var payload = packet._mutatingExtracting(80..<(80 + payloadCount))
			opened = try state.mixDH(sharedSecret: staticSecret).handshakeOpen(&payload, tag: payloadTag)
		}
		return ReceivedHandshake(
			state: opened,
			pattern: pattern,
			peerEphemeralKey: peerEphemeralKey,
			peerStaticKey: peerStaticKey
		)
	}

	package var description: String { "InitiationIdentity([redacted])" }
	package var debugDescription: String { description }
}
