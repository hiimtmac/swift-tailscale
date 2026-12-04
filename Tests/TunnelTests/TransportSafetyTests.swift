// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Testing

@testable import Tunnel

@Suite("Tunnel transport authentication and replay safety")
struct TransportSafetyTests {
	@Test("Rust encrypted packets with the Go receive cutoff")
	func reference() throws {
		var packets = 0
		var decisions = 0
		for line in TransportVectors.records.split(separator: "\n") {
			let fields = line.split(separator: " ")
			let counter = UInt64(fields[1])!
			if fields[0] == "replay" {
				// Kept as provenance; GoReplayTests checks both decisions side by side.
				decisions += 1
			} else {
				let plaintext = fields[2] == "-" ? [] : tunnelBytes(fields[2])
				let wire = tunnelBytes(fields[3])
				var packet = wire
				var recv = ReceiveSession(
					cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
					id: SessionID(2),
					clock: SuspendingClock()
				)
				do {
					var bytes = packet.mutableSpan
					if counter >= UInt64.max - 8192 {
						#expect(throws: TransportError.replayedCounter) {
							_ = try recv.decrypt(inPlace: &bytes)
						}
						expectTunnel(tunnelArray(bytes.span) == wire)
					} else {
						let range = try recv.decrypt(inPlace: &bytes)
						expectTunnel(tunnelArray(bytes.span.extracting(range)) == plaintext)
					}
				}
				// Exercise the actual sender through its monotonically increasing API.
				// Maximum-counter fixtures test receiving only; send exhaustion is separate.
				if counter <= 256 {
					var send = BidiSession.transportSender()
					for index in 0...counter {
						var encrypted = transportPacket(plaintext)
						do {
							var bytes = encrypted.mutableSpan
							try send.encrypt(inPlace: &bytes)
						}
						if index == counter { #expect(encrypted == wire) }
					}
				}
				packets += 1
			}
		}
		#expect(packets == 80 && decisions == 4096)
	}

	@Test("Every truncation and authenticated-byte mutation preserves bytes and replay state")
	func hostilePackets() throws {
		var send = BidiSession.transportSender()
		var valid = transportPacket(Array(0..<64))
		do {
			var bytes = valid.mutableSpan
			try send.encrypt(inPlace: &bytes)
		}
		for length in 0..<valid.count {
			var recv = ReceiveSession(
				cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
				id: SessionID(2),
				clock: SuspendingClock()
			)
			var packet = Array(valid.prefix(length))
			let before = packet
			do {
				var bytes = packet.mutableSpan
				#expect(throws: TransportError.self) { _ = try recv.decrypt(inPlace: &bytes) }
			}
			#expect(packet == before)
			var retry = valid
			var bytes = retry.mutableSpan
			_ = try recv.decrypt(inPlace: &bytes)
		}
		for index in [0] + Array(4..<valid.count) {
			var recv = ReceiveSession(
				cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
				id: SessionID(2),
				clock: SuspendingClock()
			)
			var packet = valid
			packet[index] ^= 1
			let before = packet
			do {
				var bytes = packet.mutableSpan
				#expect(throws: TransportError.self) { _ = try recv.decrypt(inPlace: &bytes) }
			}
			#expect(packet == before)
			var retry = valid
			var bytes = retry.mutableSpan
			_ = try recv.decrypt(inPlace: &bytes)
		}
	}

	@Test("Reordering, duplicate rejection and receive-only transfer")
	func replayAndTransfer() throws {
		var send = BidiSession.transportSender()
		var packets: [[UInt8]] = []
		for _ in 0..<258 {
			var packet = transportPacket([])
			do {
				var bytes = packet.mutableSpan
				try send.encrypt(inPlace: &bytes)
			}
			packets.append(packet)
		}
		var recv = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			id: SessionID(2),
			clock: SuspendingClock()
		)
		for counter in [0, 64, 256, 65, 255, 66] {
			var packet = packets[counter]
			var bytes = packet.mutableSpan
			let range = try recv.decrypt(inPlace: &bytes)
			#expect(range.isEmpty)
		}
		for counter in [0, 64, 65, 256] {
			var packet = packets[counter]
			do {
				var bytes = packet.mutableSpan
				#expect(throws: TransportError.replayedCounter) { _ = try recv.decrypt(inPlace: &bytes) }
			}
			#expect(packet == packets[counter])
		}
		var bidi = BidiSession(
			sendCipher: ChaCha20Poly1305(key: InlineArray(repeating: 9)),
			receive: recv,
			peerID: SessionID(1),
			isInitiator: false
		)
		do {
			var packet = packets[257]
			var bytes = packet.mutableSpan
			_ = try bidi.decrypt(inPlace: &bytes)
		}
		var previous = bidi.intoReceiveSession()
		var duplicate = packets[257]
		var bytes = duplicate.mutableSpan
		#expect(throws: TransportError.replayedCounter) { _ = try previous.decrypt(inPlace: &bytes) }
		expectTunnel(previous.id == SessionID(2))
	}

	@Test("Wrong keys, forged high counters, sender capacity and reserved-byte layer contract")
	func layerContract() throws {
		var send = BidiSession.transportSender()
		for length in 0..<32 {
			var small = Array(repeating: UInt8(99), count: length)
			do {
				var bytes = small.mutableSpan
				#expect(throws: TransportError.invalidMessage) { try send.encrypt(inPlace: &bytes) }
			}
			#expect(small == Array(repeating: 99, count: length))
		}
		var valid = transportPacket([])
		do {
			var bytes = valid.mutableSpan
			try send.encrypt(inPlace: &bytes)
		}
		guard case .transportDataHeader(let header) = try Message(valid.span) else { return }
		#expect(header.nonce == 0)
		var wrongKey = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 8)),
			id: SessionID(2),
			clock: SuspendingClock()
		)
		var copy = valid
		do {
			var bytes = copy.mutableSpan
			#expect(throws: TransportError.cipher(.authenticationFailed)) {
				_ = try wrongKey.decrypt(inPlace: &bytes)
			}
		}
		#expect(copy == valid)
		var recv = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			id: SessionID(2),
			clock: SuspendingClock()
		)
		// A forged but below-limit high counter reaches authentication and must not
		// advance history. Overlimit rejection is checked separately with valid tags.
		for i in 8..<16 { copy[i] = 255 }
		copy[15] = 127
		do {
			var bytes = copy.mutableSpan
			#expect(throws: TransportError.cipher(.authenticationFailed)) {
				_ = try recv.decrypt(inPlace: &bytes)
			}
		}
		// Rust's session layer preserves/ignores these bytes. The Go-compatible
		// endpoint receive gate that rejects them is tested with the endpoint.
		valid[1] = 255
		valid[2] = 128
		valid[3] = 1
		var bytes = valid.mutableSpan
		let range = try recv.decrypt(inPlace: &bytes)
		#expect(range.isEmpty)
	}
}

// Test-only packet construction for counters the production sender never emits.
// Uses the same fixed fixture key or a borrowed handshake key, never a copied owner.
func transportPacket(
	counter: UInt64,
	cipher: borrowing ChaCha20Poly1305,
	receiverID: SessionID = SessionID(2)
) throws(AEADError) -> InlineArray<32, UInt8> {
	var packet = InlineArray<32, UInt8>(repeating: 0)
	packet[0] = 4
	let header = TransportDataHeader(receiverID: receiverID, nonce: counter)
	let encoded = InlineArray<16, UInt8>(initializingWith: { header.append(to: &$0) })
	for i in 0..<16 { packet[i] = encoded[i] }
	for i in 0..<8 { packet[8 + i] = UInt8(truncatingIfNeeded: counter >> (i * 8)) }
	var empty = MutableSpan<UInt8>()
	let tag = try cipher.seal(nonce: NonceGenerator.transportNonce(counter), authenticating: Span(), inPlace: &empty)
	for i in 0..<16 { packet[16 + i] = tag[i] }
	return packet
}

extension TransportSafetyTests {
	@Test("Authenticated packets follow Go's inclusive window and exclusive counter limit")
	func goReceivePolicy() throws {
		let cipher = ChaCha20Poly1305(key: InlineArray(repeating: 7))
		var receive = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			id: SessionID(2),
			clock: SuspendingClock()
		)
		let limit = UInt64.max - 8192
		for counter in [limit, limit + 1, UInt64.max] {
			var packet = try transportPacket(counter: counter, cipher: cipher)
			let before = tunnelArray(packet.span)
			var bytes = packet.mutableSpan
			#expect(throws: TransportError.replayedCounter) { _ = try receive.decrypt(inPlace: &bytes) }
			expectTunnel(tunnelArray(bytes.span) == before)
		}
		// Rejected high counters did not advance the window. The exact Go edge is
		// valid; a packet 192 behind also demonstrates the Rust departure.
		for counter: UInt64 in [0, 20_000, 20_000 - 8128, 20_000 - 192] {
			var packet = try transportPacket(counter: counter, cipher: cipher)
			var bytes = packet.mutableSpan
			let range = try receive.decrypt(inPlace: &bytes)
			#expect(range.isEmpty)
		}
		var stale = try transportPacket(counter: 20_000 - 8129, cipher: cipher)
		do {
			var bytes = stale.mutableSpan
			#expect(throws: TransportError.replayedCounter) { _ = try receive.decrypt(inPlace: &bytes) }
		}
		var forged = try transportPacket(counter: 64_000, cipher: cipher)
		forged[31] ^= 1
		do {
			var bytes = forged.mutableSpan
			#expect(throws: TransportError.cipher(.authenticationFailed)) {
				_ = try receive.decrypt(inPlace: &bytes)
			}
		}
		for counter: UInt64 in [20_000 - 8127, limit - 1] {
			var packet = try transportPacket(counter: counter, cipher: cipher)
			var bytes = packet.mutableSpan
			_ = try receive.decrypt(inPlace: &bytes)
			#expect(throws: TransportError.replayedCounter) { _ = try receive.decrypt(inPlace: &bytes) }
		}
	}
}
