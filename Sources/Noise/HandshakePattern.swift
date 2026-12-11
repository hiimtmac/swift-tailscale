// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys

/// The two patterns supported by ts_noise. Both responses have empty payloads;
/// only IKpsk2 carries an initiation payload. This is not a general Noise engine.
package enum HandshakePattern: Sendable {
	case ik
	case ikpsk2

	package static let responseSize = 48  // Ephemeral key + empty payload's tag.
	package static let initiationOverhead = 96  // Ephemeral key + sealed static key + payload tag.

	private static let ikName = Array("Noise_IK_25519_ChaChaPoly_BLAKE2s".utf8)
	private static let ikpsk2Name = Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)

	func initialState<Purpose: KeyAgreementPurpose>(
		prologue: Span<UInt8>,
		responder: PublicKey<Purpose>,
		ephemeral: PublicKey<Purpose>
	) -> State {
		var state = State(protocolName: self == .ik ? Self.ikName.span : Self.ikpsk2Name.span)
		state.mixHash(prologue)
		state.mixHash(responder.copyBytes().span)
		mixEphemeral(ephemeral, into: &state)
		return state
	}

	func mixEphemeral<Purpose: KeyAgreementPurpose>(
		_ key: PublicKey<Purpose>,
		into state: inout State
	) {
		switch self {
		case .ik: state.mixHash(key.copyBytes().span)
		case .ikpsk2: state.mixHashAndKey(key)
		}
	}

	func validatePayload(
		count: Int,
		packetCount: Int
	) throws(HandshakeError) {
		guard count >= 0, count <= Int.max - Self.initiationOverhead,
			self == .ikpsk2 || count == 0,
			packetCount == Self.initiationOverhead + count
		else { throw .invalidPacketSize }
	}

	func validatePSK(_ psk: InlineArray<32, UInt8>?) throws(HandshakeError) {
		guard (self == .ikpsk2) == (psk != nil) else { throw .invalidPSK }
	}
}
