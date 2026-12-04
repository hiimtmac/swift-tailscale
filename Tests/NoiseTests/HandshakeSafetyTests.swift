// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@testable import Noise

func handshakeBytes(_ hex: String) -> [UInt8] {
	let text = Array(hex.utf8)

	func nibble(_ c: UInt8) -> UInt8 {
		c <= 57 ? c - 48 : c - 87
	}

	return stride(from: 0, to: text.count, by: 2).map { nibble(text[$0]) * 16 + nibble(text[$0 + 1]) }
}

@Suite("Noise handshake safety")
struct HandshakeSafetyTests {
	@Test(
		"Every response byte is authenticated; failed attempts preserve retry",
		arguments: [false, true]
	)
	func retry(psk: Bool) throws {
		let pattern: HandshakePattern = psk ? .ikpsk2 : .ik
		let initiator = try NodePrivateKey.testKey(0)
		let responder = try NodePrivateKey.testKey(64)
		let prologue = Array("TEST HANDSHAKE".utf8)
		let payload = psk ? Array("TEST PAYLOAD".utf8) : []
		let secret: InlineArray<32, UInt8>? = psk ? InlineArray { 128 + UInt8($0) } : nil
		var packet = [UInt8](repeating: 0, count: 96 + payload.count)
		var sent: SentHandshake<Node>
		do {
			var bytes = packet.mutableSpan
			sent = try SentHandshake(
				pattern: pattern,
				staticKey: initiator,
				ephemeralKey: NodePrivateKey.testKey(32),
				peerStaticKey: responder.publicKey,
				prologue: prologue.span,
				payload: payload.span,
				output: &bytes
			)
		}
		let response = handshakeBytes(psk ? HandshakeVectors.ikpsk2Resp : HandshakeVectors.ikResp)
		for count in 0..<48 {
			#expect(throws: HandshakeError.invalidPacketSize) {
				_ = try sent.finish(
					packet: response.span.extracting(..<count),
					staticKey: initiator,
					psk: secret
				)
			}
		}
		#expect(throws: HandshakeError.invalidPacketSize) {
			_ = try sent.finish(packet: (response + [0]).span, staticKey: initiator, psk: secret)
		}
		for i in response.indices {
			var corrupt = response
			corrupt[i] ^= 1
			#expect(throws: HandshakeError.authenticationFailed) {
				_ = try sent.finish(packet: corrupt.span, staticKey: initiator, psk: secret)
			}
			#expect(corrupt[i] == response[i] ^ 1)
		}
		var lowOrder = response
		for i in 0..<32 { lowOrder[i] = 0 }
		#expect(throws: HandshakeError.invalidPublicKey) {
			_ = try sent.finish(packet: lowOrder.span, staticKey: initiator, psk: secret)
		}
		#expect(throws: HandshakeError.authenticationFailed) {
			_ = try sent.finish(packet: response.span, staticKey: responder, psk: secret)
		}
		#expect(throws: HandshakeError.invalidPSK) {
			_ = try sent.finish(
				packet: response.span,
				staticKey: initiator,
				psk: psk ? nil : InlineArray(repeating: 0)
			)
		}
		if psk {
			#expect(throws: HandshakeError.authenticationFailed) {
				_ = try sent.finish(
					packet: response.span,
					staticKey: initiator,
					psk: InlineArray(repeating: 0)
				)
			}
		}
		_ = try sent.finish(packet: response.span, staticKey: initiator, psk: secret)
		#expect(throws: HandshakeError.alreadyFinished) {
			_ = try sent.finish(packet: response.span, staticKey: initiator, psk: secret)
		}
		#expect(sent.description == "SentHandshake([redacted])")
	}

	@Test("Initiation parsing validates lengths, prologue, and every byte", arguments: [false, true])
	func hostileInitiation(psk: Bool) throws {
		let pattern: HandshakePattern = psk ? .ikpsk2 : .ik
		let responder = try NodePrivateKey.testKey(64)
		let prologue = Array("TEST HANDSHAKE".utf8)
		let payloadCount = psk ? 12 : 0
		let original = handshakeBytes(psk ? HandshakeVectors.ikpsk2Init : HandshakeVectors.ikInit)
		for count in 0..<(original.count + 2) where count != original.count {
			var packet = Array((original + [0]).prefix(count))
			var bytes = packet.mutableSpan
			#expect(throws: HandshakeError.invalidPacketSize) {
				_ = try ReceivedHandshake(
					pattern: pattern,
					packet: &bytes,
					payloadCount: payloadCount,
					prologue: prologue.span,
					staticKey: responder
				)
			}
		}
		for i in original.indices {
			var packet = original
			packet[i] ^= 1
			var bytes = packet.mutableSpan
			#expect(throws: HandshakeError.authenticationFailed) {
				_ = try ReceivedHandshake(
					pattern: pattern,
					packet: &bytes,
					payloadCount: payloadCount,
					prologue: prologue.span,
					staticKey: responder
				)
			}
		}
		for count in [-1, Int.max, payloadCount + 1] {
			var packet = original
			var bytes = packet.mutableSpan
			#expect(throws: HandshakeError.invalidPacketSize) {
				_ = try ReceivedHandshake(
					pattern: pattern,
					packet: &bytes,
					payloadCount: count,
					prologue: prologue.span,
					staticKey: responder
				)
			}
		}
		var packet = original
		do {
			var bytes = packet.mutableSpan
			#expect(throws: HandshakeError.authenticationFailed) {
				_ = try ReceivedHandshake(
					pattern: pattern,
					packet: &bytes,
					payloadCount: payloadCount,
					prologue: Span(),
					staticKey: responder
				)
			}
		}
		#expect(packet == original)
		packet = original
		for i in 0..<32 { packet[i] = 0 }
		do {
			var bytes = packet.mutableSpan
			#expect(throws: HandshakeError.invalidPublicKey) {
				_ = try ReceivedHandshake(
					pattern: pattern,
					packet: &bytes,
					payloadCount: payloadCount,
					prologue: prologue.span,
					staticKey: responder
				)
			}
		}
	}

	@Test("Late initiation failure preserves Rust's partially decrypted packet behavior")
	func lateFailure() throws {
		let responder = try NodePrivateKey.testKey(64)
		let initiator = try NodePrivateKey.testKey(0)
		var packet = handshakeBytes(HandshakeVectors.ikpsk2Init)
		packet[packet.count - 1] ^= 1
		let corrupt = packet
		do {
			var bytes = packet.mutableSpan
			#expect(throws: HandshakeError.authenticationFailed) {
				_ = try ReceivedHandshake(
					pattern: .ikpsk2,
					packet: &bytes,
					payloadCount: 12,
					prologue: Array("TEST HANDSHAKE".utf8).span,
					staticKey: responder
				)
			}
		}
		#expect(Array(packet[32..<64]) == noiseArray(initiator.publicKey.copyBytes().span))
		#expect(Array(packet[80...]) == Array(corrupt[80...]))
	}

	@Test("Outgoing size and pattern checks reject invalid calls before writing")
	func outgoingValidation() throws {
		let local = try NodePrivateKey.testKey(0)
		let peer = try NodePrivateKey.testKey(64)
		for count in [0, 95, 97] {
			var output = [UInt8](repeating: 0xa5, count: count)
			do {
				var bytes = output.mutableSpan
				#expect(throws: HandshakeError.invalidPacketSize) {
					_ = try SentHandshake(
						pattern: .ik,
						staticKey: local,
						peerStaticKey: peer.publicKey,
						prologue: Span(),
						output: &bytes
					)
				}
			}
			#expect(output.allSatisfy { $0 == 0xa5 })
		}
		var output = InlineArray<97, UInt8>(repeating: 0xa5)
		do {
			var bytes = output.mutableSpan
			#expect(throws: HandshakeError.invalidPacketSize) {
				_ = try SentHandshake(
					pattern: .ik,
					staticKey: local,
					peerStaticKey: peer.publicKey,
					prologue: Span(),
					payload: [1].span,
					output: &bytes
				)
			}
		}
		for invalidSize in [true, false] {
			var packet = handshakeBytes(HandshakeVectors.ikInit)
			let received: ReceivedHandshake<Node>
			do {
				var bytes = packet.mutableSpan
				received = try ReceivedHandshake(
					pattern: .ik,
					packet: &bytes,
					prologue: Array("TEST HANDSHAKE".utf8).span,
					staticKey: peer
				)
			}
			var response = [UInt8](repeating: 0xa5, count: invalidSize ? 49 : 48)
			do {
				var bytes = response.mutableSpan
				do {
					_ = try received.finish(psk: InlineArray(repeating: 0), output: &bytes)
					Issue.record("Invalid response output unexpectedly accepted")
				} catch {
					#expect(error == (invalidSize ? .invalidPacketSize : .invalidPSK))
				}
			}
			#expect(response.allSatisfy { $0 == 0xa5 })
		}
	}

	@Test("Authenticated low-order identity is rejected before payload processing")
	func lowOrderIdentity() throws {
		let responder = try NodePrivateKey.testKey(64)
		let ephemeral = try NodePrivateKey.testKey(32)
		var state = HandshakePattern.ik.initialState(
			prologue: Span(),
			responder: responder.publicKey,
			ephemeral: ephemeral.publicKey
		)
		var identity = InlineArray<32, UInt8>(repeating: 0)
		var tag = InlineArray<16, UInt8>(repeating: 0)
		do {
			var bytes = identity.mutableSpan
			state = try state.mixDH(privateKey: ephemeral, publicKey: responder.publicKey)
				.seal(inPlace: &bytes, tag: &tag)
		}
		var packet =
			noiseArray(ephemeral.publicKey.copyBytes().span)
			+ noiseArray(identity.span) + noiseArray(tag.span) + [UInt8](repeating: 0, count: 16)
		var bytes = packet.mutableSpan
		#expect(throws: HandshakeError.invalidPublicKey) {
			_ = try ReceivedHandshake(
				pattern: .ik,
				packet: &bytes,
				prologue: Span(),
				staticKey: responder
			)
		}
	}

	@Test("Random ephemeral keys, scoped slices, and both key purposes", arguments: [0, 1, 12, 129])
	func randomRoundTrip(count: Int) throws {
		try roundTrip(Node.self, count: count)
		try roundTrip(Machine.self, count: count)
	}

	private func roundTrip<Purpose: KeyAgreementPurpose>(
		_: Purpose.Type,
		count: Int
	) throws {
		let initiator = PrivateKey<Purpose>()
		let responder = PrivateKey<Purpose>()
		let pattern: HandshakePattern = count == 0 ? .ik : .ikpsk2
		let secret: InlineArray<32, UInt8>? = count == 0 ? nil : InlineArray(repeating: 42)
		let payload = (0..<count).map { UInt8(truncatingIfNeeded: $0) }
		var packet = [UInt8](repeating: 0xa5, count: 98 + count)
		var sent: SentHandshake<Purpose>
		let received: ReceivedHandshake<Purpose>
		do {
			var storage = packet.mutableSpan
			var bytes = storage._mutatingExtracting(1..<(97 + count))
			sent = try SentHandshake(
				pattern: pattern,
				staticKey: initiator,
				peerStaticKey: responder.publicKey,
				prologue: Span(),
				payload: payload.span,
				output: &bytes
			)
			received = try ReceivedHandshake(
				pattern: pattern,
				packet: &bytes,
				payloadCount: count,
				prologue: Span(),
				staticKey: responder
			)
		}
		#expect(packet.first == 0xa5 && packet.last == 0xa5)
		#expect(Array(packet[81..<(81 + count)]) == payload)
		#expect(received.peerStaticKey == initiator.publicKey)
		#expect(received.debugDescription == "ReceivedHandshake([redacted])")
		var response = InlineArray<50, UInt8>(repeating: 0xa5)
		let responderSession: Session
		do {
			var storage = response.mutableSpan
			var bytes = storage._mutatingExtracting(1..<49)
			responderSession = try received.finish(psk: secret, output: &bytes)
		}
		#expect(response[0] == 0xa5 && response[49] == 0xa5)
		let initiatorSession = try sent.finish(
			packet: response.span.extracting(1..<49),
			staticKey: initiator,
			psk: secret
		)
		let first = try (initiatorSession.initiatorToResponder).sessionTag()
		let second = try (responderSession.initiatorToResponder).sessionTag()
		#expect(noiseArray(first.span) == noiseArray(second.span))
	}
}
