// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys
import Testing

@testable import Noise

@Suite("Published Cacophony IK and IKpsk2 vectors")
struct PublishedHandshakeTests {
	@Test(
		"Full published payloads, transcript hash, and four transport messages",
		arguments: CacophonyVectors.cases
	)
	func fullVector(vector: CacophonyVector) throws {
		let initiator = try key(vector.initiator)
		let ephemeral = try key(vector.initiatorEphemeral)
		let responder = try key(vector.responder)
		let remoteEphemeral = try key(vector.responderEphemeral)
		let pattern: HandshakePattern = vector.psk == nil ? .ik : .ikpsk2
		let prologue = handshakeBytes(vector.prologue)
		var state = pattern.initialState(
			prologue: prologue.span,
			responder: responder.publicKey,
			ephemeral: ephemeral.publicKey
		)
		var identity = initiator.publicKey.copyBytes()
		var tag = InlineArray<16, UInt8>(repeating: 0)
		do {
			var bytes = identity.mutableSpan
			state = try state.mixDH(privateKey: ephemeral, publicKey: responder.publicKey)
				.seal(inPlace: &bytes, tag: &tag)
		}
		var packet =
			noiseArray(ephemeral.publicKey.copyBytes().span)
			+ noiseArray(identity.span) + noiseArray(tag.span)
		var payload = handshakeBytes(vector.payloads[0])
		do {
			var bytes = payload.mutableSpan
			state = try state.mixDH(privateKey: initiator, publicKey: responder.publicKey)
				.seal(inPlace: &bytes, tag: &tag)
		}
		packet += payload + noiseArray(tag.span)
		#expect(noiseHex(packet.span) == vector.ciphertexts[0])
		pattern.mixEphemeral(remoteEphemeral.publicKey, into: &state)
		var keyed = try state.mixDH(privateKey: ephemeral, publicKey: remoteEphemeral.publicKey)
			.mixDH(privateKey: initiator, publicKey: remoteEphemeral.publicKey)
		if let psk = vector.psk { keyed = keyed.mixPSK(fixedBytes(psk)) }
		payload = handshakeBytes(vector.payloads[1])
		do {
			var bytes = payload.mutableSpan
			state = try keyed.seal(inPlace: &bytes, tag: &tag)
		}
		packet = noiseArray(remoteEphemeral.publicKey.copyBytes().span) + payload + noiseArray(tag.span)
		#expect(noiseHex(packet.span) == vector.ciphertexts[1])
		let hash = state.withHash { noiseHex($0) }
		#expect(hash == vector.hash)
		let session = state.finish(role: .initiator)
		try checkTransport(session, vector: vector)
	}

	@Test(
		"Restricted production packets and published directional transport outputs",
		arguments: CacophonyVectors.cases
	)
	func productionVector(vector: CacophonyVector) throws {
		let initiator = try key(vector.initiator)
		let responder = try key(vector.responder)
		let pattern: HandshakePattern = vector.psk == nil ? .ik : .ikpsk2
		let psk = vector.psk.map { fixedBytes($0) }
		let prologue = handshakeBytes(vector.prologue)
		// ts_noise IK has no initiation payload; IKpsk2 can use the exact vector.
		let payload = pattern == .ik ? [] : handshakeBytes(vector.payloads[0])
		var packet = [UInt8](repeating: 0, count: 96 + payload.count)
		var sent: SentHandshake<Node>
		do {
			var bytes = packet.mutableSpan
			sent = try SentHandshake(
				pattern: pattern,
				staticKey: initiator,
				ephemeralKey: key(vector.initiatorEphemeral),
				peerStaticKey: responder.publicKey,
				prologue: prologue.span,
				payload: payload.span,
				output: &bytes
			)
		}
		let prefix = pattern == .ik ? 80 : packet.count
		#expect(
			noiseHex(packet.span.extracting(..<prefix))
				== String(vector.ciphertexts[0].prefix(prefix * 2))
		)
		let received: ReceivedHandshake<Node>
		do {
			var bytes = packet.mutableSpan
			received = try ReceivedHandshake(
				pattern: pattern,
				packet: &bytes,
				payloadCount: payload.count,
				prologue: prologue.span,
				staticKey: responder
			)
		}
		#expect(received.peerStaticKey == initiator.publicKey)
		#expect(Array(packet[80..<(80 + payload.count)]) == payload)
		var response = InlineArray<48, UInt8>(repeating: 0)
		let responderSession: Session
		do {
			var bytes = response.mutableSpan
			responderSession = try received.finish(
				ephemeralKey: key(vector.responderEphemeral),
				psk: psk,
				output: &bytes
			)
		}
		let initiatorSession = try sent.finish(packet: response.span, staticKey: initiator, psk: psk)
		// Payloads change the transcript and handshake tags, but not the chaining
		// key. Both restricted endpoints must produce the published transport keys.
		try checkTransport(initiatorSession, vector: vector)
		try checkTransport(responderSession, vector: vector)
	}

	private func fixedBytes(_ hex: String) -> InlineArray<32, UInt8> {
		let bytes = handshakeBytes(hex)
		precondition(bytes.count == 32)
		return InlineArray { bytes[$0] }
	}

	private func key(_ hex: String) throws(KeyImportError) -> NodePrivateKey {
		try NodePrivateKey(bytes: fixedBytes(hex))
	}

	private func checkTransport(
		_ session: borrowing Session,
		vector: CacophonyVector
	) throws {
		for i in 2..<6 {
			var payload = handshakeBytes(vector.payloads[i])
			var nonce = InlineArray<12, UInt8>(repeating: 0)
			nonce[4] = UInt8((i - 2) / 2)
			let tag: InlineArray<16, UInt8>
			do {
				var bytes = payload.mutableSpan
				if i.isMultiple(of: 2) {
					tag = try session.initiatorToResponder.seal(
						nonce: nonce,
						authenticating: Span(),
						inPlace: &bytes
					)
				} else {
					tag = try session.responderToInitiator.seal(
						nonce: nonce,
						authenticating: Span(),
						inPlace: &bytes
					)
				}
			}
			#expect(noiseHex((payload + noiseArray(tag.span)).span) == vector.ciphertexts[i])
		}
	}
}
