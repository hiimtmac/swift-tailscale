// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

/// A sent initiation waiting for a response. Failure preserves the pending
/// secrets for retry; success destroys them and makes future attempts fail.
package struct SentHandshake<Purpose: KeyAgreementPurpose>: ~Copyable, Sendable {
	private let pattern: HandshakePattern
	private var pending: PendingHandshake<Purpose>?

	/// Writes exactly 96 + payload.count bytes. IK requires an empty payload.
	/// Retain the packet itself for retransmission; do not regenerate it with a
	/// reused ephemeral key. On error, discard the output buffer's contents.
	package init(
		pattern: HandshakePattern,
		staticKey: borrowing PrivateKey<Purpose>,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8> = Span(),
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		try self.init(
			pattern: pattern,
			staticKey: staticKey,
			ephemeralKey: PrivateKey<Purpose>(),
			peerStaticKey: peerStaticKey,
			prologue: prologue,
			payload: payload,
			output: &output
		)
	}

	/// As ``init(pattern:staticKey:peerStaticKey:prologue:payload:output:)``,
	/// with the static-static agreement from
	/// `staticKey.handshakeSecret(with: peerStaticKey)`, computed once per peer.
	package init(
		pattern: HandshakePattern,
		staticKey: borrowing PrivateKey<Purpose>,
		staticSecret: borrowing SharedSecret,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8> = Span(),
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		try self.init(
			pattern: pattern,
			staticKey: staticKey,
			staticSecret: staticSecret,
			ephemeralKey: PrivateKey<Purpose>(),
			peerStaticKey: peerStaticKey,
			prologue: prologue,
			payload: payload,
			output: &output
		)
	}

	// Deterministic ephemeral injection is internal and available to @testable
	// tests only; ordinary callers always obtain a fresh native random key.
	init(
		pattern: HandshakePattern,
		staticKey: borrowing PrivateKey<Purpose>,
		ephemeralKey: consuming PrivateKey<Purpose>,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8> = Span(),
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		try pattern.validatePayload(count: payload.count, packetCount: output.count)
		let staticSecret = try staticKey.handshakeSecret(with: peerStaticKey)
		try self.init(
			pattern: pattern,
			staticKey: staticKey,
			staticSecret: staticSecret,
			ephemeralKey: ephemeralKey,
			peerStaticKey: peerStaticKey,
			prologue: prologue,
			payload: payload,
			output: &output
		)
	}

	init(
		pattern: HandshakePattern,
		staticKey: borrowing PrivateKey<Purpose>,
		staticSecret: borrowing SharedSecret,
		ephemeralKey: consuming PrivateKey<Purpose>,
		peerStaticKey: PublicKey<Purpose>,
		prologue: Span<UInt8>,
		payload: Span<UInt8>,
		output: inout MutableSpan<UInt8>
	) throws(HandshakeError) {
		try pattern.validatePayload(count: payload.count, packetCount: output.count)
		let ephemeralPublicKey = ephemeralKey.publicKey
		let ephemeral = ephemeralPublicKey.copyBytes()
		let identity = staticKey.publicKey.copyBytes()
		for i in 0..<32 {
			output[i] = ephemeral[i]
			output[32 + i] = identity[i]
		}
		for i in payload.indices { output[80 + i] = payload[i] }
		var state = pattern.initialState(
			prologue: prologue,
			responder: peerStaticKey,
			ephemeral: ephemeralPublicKey
		)
		var tag = InlineArray<16, UInt8>(repeating: 0)
		do {
			var identityBytes = output._mutatingExtracting(32..<64)
			state = try state.handshakeDH(ephemeralKey, peerStaticKey)
				.handshakeSeal(&identityBytes, tag: &tag)
		}
		for i in 0..<16 { output[64 + i] = tag[i] }
		do {
			var payloadBytes = output._mutatingExtracting(80..<(80 + payload.count))
			state = try state.mixDH(sharedSecret: staticSecret)
				.handshakeSeal(&payloadBytes, tag: &tag)
		}
		for i in 0..<16 { output[80 + payload.count + i] = tag[i] }
		self.pattern = pattern
		pending = PendingHandshake(state: state, ephemeralKey: ephemeralKey)
	}

	/// Reads exactly 48 bytes without modifying the response. Requires a PSK
	/// only for IKpsk2. Every thrown error leaves this handshake retryable.
	package mutating func finish(
		packet: Span<UInt8>,
		staticKey: borrowing PrivateKey<Purpose>,
		psk: InlineArray<32, UInt8>? = nil
	) throws(HandshakeError) -> Session {
		let session: Session
		// This Swift 6.4 stdlib lacks Optional.ref. A borrowing switch keeps the
		// payload in place; no consume-and-rebuild retry path is needed.
		switch pending {
		case .none: throw .alreadyFinished
		case .some(let pending):
			guard packet.count == HandshakePattern.responseSize else { throw .invalidPacketSize }
			try pattern.validatePSK(psk)
			session = try pending.finish(pattern: pattern, packet: packet, staticKey: staticKey, psk: psk)
		}
		pending = nil
		return session
	}

	package var description: String { "SentHandshake([redacted])" }
	package var debugDescription: String { description }
}
