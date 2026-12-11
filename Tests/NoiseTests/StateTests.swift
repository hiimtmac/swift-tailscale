// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_noise/src/{core,ik,ikpsk2}.rs.
// Exercises the production IK/IKpsk2 handshake APIs.
import CryptoPrimitives
import Keys
import Testing

@testable import Noise

func noiseArray(_ bytes: Span<UInt8>) -> [UInt8] {
	var output: [UInt8] = []
	for byteIndex in bytes.indices {
		let byte = bytes[byteIndex]
		output.append(byte)
	}
	return output
}

func noiseHex(_ bytes: Span<UInt8>) -> String {
	let digits = Array("0123456789abcdef".utf8)
	var output: [UInt8] = []
	for index in bytes.indices {
		let byte = bytes[index]
		output += [digits[Int(byte >> 4)], digits[Int(byte & 15)]]
	}
	return String(decoding: output, as: UTF8.self)
}

@Suite("ts_noise::core::tests")
struct CorePortedTests {
	@Test("test_zeroize")
	func zeroize() throws {
		// Swift has no native ZeroizeOnDrop trait. Storage/destruction evidence is
		// checked by check-noise-state.sh and check-key-erasure.sh, not this marker alone.
		func assertOwned<T: ~Copyable & Sendable>(_ value: consuming T) {}

		try assertOwned(NodePrivateKey.testKey(0))
		assertOwned(ChaCha20Poly1305(key: InlineArray(repeating: 0)))
		assertOwned(State(protocolName: Array("Noise_IK_25519_ChaChaPoly_BLAKE2s".utf8).span))
	}
}

@Suite("ts_noise::ik::tests")
struct IKPortedTests {
	@Test("test_handshake")
	func handshake() throws {
		try exerciseHandshake(psk: false)
	}
}

@Suite("ts_noise::ikpsk2::tests")
struct IKpsk2PortedTests {
	@Test("test_handshake")
	func handshake() throws {
		try exerciseHandshake(psk: true)
	}
}

private func exerciseHandshake(psk: Bool) throws {
	let initiator = try NodePrivateKey.testKey(0)
	let responder = try NodePrivateKey.testKey(64)
	let prologue = Array("TEST HANDSHAKE".utf8)
	let payload = psk ? Array("TEST PAYLOAD".utf8) : []
	let preshared: InlineArray<32, UInt8>? = psk ? InlineArray { 128 + UInt8($0) } : nil
	let pattern: HandshakePattern = psk ? .ikpsk2 : .ik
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
	#expect(noiseHex(packet.span) == (psk ? HandshakeVectors.ikpsk2Init : HandshakeVectors.ikInit))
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
			ephemeralKey: NodePrivateKey.testKey(96),
			psk: preshared,
			output: &bytes
		)
	}
	#expect(noiseHex(response.span) == (psk ? HandshakeVectors.ikpsk2Resp : HandshakeVectors.ikResp))
	let initiatorSession = try sent.finish(
		packet: response.span,
		staticKey: initiator,
		psk: preshared
	)
	let send1 = try (initiatorSession.initiatorToResponder).sessionTag()
	let send2 = try (responderSession.initiatorToResponder).sessionTag()
	let receive1 = try (initiatorSession.responderToInitiator).sessionTag()
	let receive2 = try (responderSession.responderToInitiator).sessionTag()
	#expect(noiseArray(send1.span) == noiseArray(send2.span))
	#expect(noiseArray(receive1.span) == noiseArray(receive2.span))
	#expect(noiseArray(send1.span) != noiseArray(receive1.span))
	#expect(initiatorSession.role == .initiator)
	#expect(responderSession.role == .responder)
}

extension NodePrivateKey {
	static func testKey(_ start: UInt8) throws(KeyImportError) -> NodePrivateKey {
		try NodePrivateKey(bytes: InlineArray { start + UInt8($0) })
	}
}

extension ChaCha20Poly1305 {
	func sessionTag() throws(AEADError) -> InlineArray<16, UInt8> {
		var empty = MutableSpan<UInt8>()
		return try seal(nonce: InlineArray(repeating: 0), authenticating: Span(), inPlace: &empty)
	}
}
