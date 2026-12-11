// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys
import Noise
import Testing

@Suite("Noise Rust differential state cases")
struct StateDifferentialTests {
	@Test("Ciphertext, tags, opening, and both split directions", arguments: NoiseStateVectors.cases)
	func differential(vector: NoiseStateVector) throws {
		let local = try NodePrivateKey(bytes: InlineArray(repeating: 7))
		let peer = try NodePrivateKey(bytes: InlineArray(repeating: 9)).publicKey
		let extra = try NodePrivateKey(bytes: InlineArray(repeating: 13))
		let name = (0..<vector.protocolCount).map { UInt8(truncatingIfNeeded: $0 * 17 + 3) }
		let original = (0..<vector.messageCount).map { UInt8(truncatingIfNeeded: $0 * 31 + 19) }
		var state = State(protocolName: name.span)
		state.mixHash([1, 2, 3].span, [4, 5].span)
		if vector.mode >= 1 { state.mixHashAndKey(peer) }
		let retry = state.clone()

		func prepare(_ state: consuming State) throws(KeyAgreementError) -> StateWithAead {
			var keyed = try state.mixDH(privateKey: local, publicKey: peer)
			if vector.mode == 2 {
				keyed = try keyed.mixDH(privateKey: extra, publicKey: peer)
					.mixPSK(InlineArray(repeating: 11))
			}
			return keyed
		}

		var buffer = original
		var tag = InlineArray<16, UInt8>(repeating: 0)
		let sent: Session
		do {
			var message = buffer.mutableSpan
			sent = try prepare(state).seal(inPlace: &message, tag: &tag).finish(role: .initiator)
		}
		#expect(noiseHex(buffer.span) == vector.ciphertext)
		#expect(noiseHex(tag.span) == vector.tag)
		let received: Session
		do {
			var message = buffer.mutableSpan
			received = try prepare(retry).open(inPlace: &message, tag: tag).finish(role: .responder)
		}
		#expect(buffer == original)
		let sentInitiator = try (sent.initiatorToResponder).sessionTag()
		let sentResponder = try (sent.responderToInitiator).sessionTag()
		let receivedInitiator = try (received.initiatorToResponder).sessionTag()
		let receivedResponder = try (received.responderToInitiator).sessionTag()
		#expect(noiseHex(sentInitiator.span) == vector.initiatorTag)
		#expect(noiseHex(sentResponder.span) == vector.responderTag)
		#expect(noiseHex(receivedInitiator.span) == vector.initiatorTag)
		#expect(noiseHex(receivedResponder.span) == vector.responderTag)
	}
}
