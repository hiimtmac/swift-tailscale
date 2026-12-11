// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/handshake.rs. Random ephemeral generation is timed.
import Benchmark
import CryptoPrimitives
import Keys
import Noise
private let handshakeInitiator = try! NodePrivateKey(bytes: InlineArray(repeating: 7))
private let handshakeResponder = try! NodePrivateKey(bytes: InlineArray(repeating: 9))
private let handshakePrologue = Array("TEST HANDSHAKE".utf8)
private let handshakePayload = InlineArray<12, UInt8> { UInt8($0) }
private let handshakePSK = InlineArray<32, UInt8>(repeating: 11)

private func handshakeTag(_ cipher: borrowing ChaCha20Poly1305) -> InlineArray<16, UInt8> {
	var empty = MutableSpan<UInt8>()
	return try! cipher.seal(
		nonce: InlineArray(repeating: 0),
		authenticating: Span(),
		inPlace: &empty
	)
}

@inline(never)
private func handshakeBatch(psk: Bool) -> Int {
	var total = 0
	for _ in 0..<16 {
		let pattern: HandshakePattern = psk ? .ikpsk2 : .ik
		var packet = InlineArray<108, UInt8>(repeating: 0)
		var sent: SentHandshake<Node>
		let received: ReceivedHandshake<Node>
		do {
			var storage = packet.mutableSpan
			var bytes = storage._mutatingExtracting(..<(psk ? 108 : 96))
			sent = try! SentHandshake(
				pattern: pattern,
				staticKey: handshakeInitiator,
				peerStaticKey: handshakeResponder.publicKey,
				prologue: handshakePrologue.span,
				payload: psk ? handshakePayload.span : Span(),
				output: &bytes
			)
		}
		blackHole(packet)
		do {
			var storage = packet.mutableSpan
			var bytes = storage._mutatingExtracting(..<(psk ? 108 : 96))
			received = try! ReceivedHandshake(
				pattern: pattern,
				packet: &bytes,
				payloadCount: psk ? 12 : 0,
				prologue: handshakePrologue.span,
				staticKey: handshakeResponder
			)
		}
		var response = InlineArray<48, UInt8>(repeating: 0)
		let responderSession: Session
		do {
			var bytes = response.mutableSpan
			responderSession = try! received.finish(psk: psk ? handshakePSK : nil, output: &bytes)
		}
		blackHole(response)
		let initiatorSession = try! sent.finish(
			packet: response.span,
			staticKey: handshakeInitiator,
			psk: psk ? handshakePSK : nil
		)
		let first = handshakeTag(initiatorSession.initiatorToResponder)
		let second = handshakeTag(responderSession.initiatorToResponder)
		blackHole(first)
		blackHole(second)
		var equal = true
		for i in 0..<16 { equal = equal && first[i] == second[i] }
		total += equal ? 1 : 0
	}
	return total
}

extension Runner {
	static func registerHandshakeBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for psk in [false, true] {
			precondition(handshakeBatch(psk: psk) == 16)
			Benchmark("handshake.\(psk ? "ikpsk2" : "ik")", configuration: configuration) { _ in
				blackHole(handshakeBatch(psk: psk))
			}
		}
	}
}
