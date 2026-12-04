// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Contract tests for tailscale-rs v0.6.1 ts_tunnel/src/messages.rs.
// That source has no unit tests; these are new tests, not invented upstream paths.

import Testing
import Tunnel

@Suite("WireGuard message format contracts (ts_tunnel::messages)")
struct MessageTests {
	@Test("Message::try_from: all discriminators and length boundaries")
	func discriminatorAndLength() {
		for type in UInt8.min...UInt8.max {
			for length in [0, 1, 3, 4, 15, 16, 17, 31, 32, 63, 64, 65, 91, 92, 93, 147, 148, 149, 1500] {
				let bytes = messageBytes(type: type, count: length)
				let accepted =
					(type == 1 && length == 148) || (type == 2 && length == 92)
					|| (type == 3 && length == 64) || (type == 4 && length >= 16)
				#expect(((try? Message(bytes.span)) != nil) == accepted)
			}
		}
	}

	@Test("Every truncated fixed message and transport header fails")
	func everyTruncation() {
		for (type, size) in [(UInt8(1), 148), (2, 92), (3, 64), (4, 16)] {
			let bytes = messageBytes(type: type, count: size)
			for length in 0..<size {
				#expect(throws: MessageError.self) { try Message(bytes.span.extracting(..<length)) }
			}
		}
	}

	@Test("Initiation: sender, 108 Noise bytes, and both MACs")
	func initiation() throws {
		let bytes = messageBytes(type: 1, count: 148)
		let message = try Message(bytes.span)
		guard case .handshakeInitiation(let value) = message else {
			Issue.record("Expected initiation")
			return
		}
		#expect(message.messageType == .handshakeInitiation)
		#expect(message.receiverID == nil)
		#expect(value.senderID.rawValue == 0x0706_0504)
		expectBytes(value.reserved.span, bytes.span.extracting(1..<4))
		expectBytes(value.noise.span, bytes.span.extracting(8..<116))
		expectBytes(value.mac1.span, bytes.span.extracting(116..<132))
		expectBytes(value.mac2.span, bytes.span.extracting(132..<148))
	}

	@Test("Response: both IDs, 48 Noise bytes, and both MACs")
	func response() throws {
		let bytes = messageBytes(type: 2, count: 92)
		let message = try Message(bytes.span)
		guard case .handshakeResponse(let value) = message else {
			Issue.record("Expected response")
			return
		}
		#expect(value.senderID.rawValue == 0x0706_0504)
		#expect(value.receiverID.rawValue == 0x0b0a_0908)
		#expect(message.receiverID == value.receiverID)
		expectBytes(value.noise.span, bytes.span.extracting(12..<60))
		expectBytes(value.mac1.span, bytes.span.extracting(60..<76))
		expectBytes(value.mac2.span, bytes.span.extracting(76..<92))
	}

	@Test("Cookie reply: receiver, 24-byte nonce, 32-byte sealed cookie")
	func cookie() throws {
		let bytes = messageBytes(type: 3, count: 64)
		let message = try Message(bytes.span)
		guard case .cookieReply(let value) = message else {
			Issue.record("Expected cookie reply")
			return
		}
		#expect(value.receiverID.rawValue == 0x0706_0504)
		#expect(message.receiverID == value.receiverID)
		expectBytes(value.nonce.span, bytes.span.extracting(8..<32))
		expectBytes(value.cookieSealed.span, bytes.span.extracting(32..<64))
	}

	@Test(
		"Transport: little-endian receiver and nonce; payload is not copied",
		arguments: [16, 17, 32, 1500, 65535]
	)
	func transport(length: Int) throws {
		let bytes = messageBytes(type: 4, count: length)
		let message = try Message(bytes.span)
		guard case .transportDataHeader(let value) = message else {
			Issue.record("Expected transport header")
			return
		}
		#expect(message.encodedSize == 16)
		#expect(message.receiverID == SessionID(0x0706_0504))
		#expect(value.nonce == 0x0f0e_0d0c_0b0a_0908)
		try withTemporaryAllocation(of: UInt8.self, capacity: 16) { output in
			try message.write(to: &output)
			expectBytes(output.span, bytes.span.extracting(..<16))
		}
	}

	@Test("Defaults emit canonical zero-reserved layouts")
	func defaults() throws {
		let messages: [Message] = [
			.handshakeInitiation(HandshakeInitiation()), .handshakeResponse(HandshakeResponse()),
			.cookieReply(CookieReply()), .transportDataHeader(TransportDataHeader()),
		]
		for (index, message) in messages.enumerated() {
			#expect(message.encodedSize == [148, 92, 64, 16][index])
			try withTemporaryAllocation(of: UInt8.self, capacity: message.encodedSize) { output in
				try message.write(to: &output)
				#expect(output.span[0] == UInt8(index + 1))
				for i in 1..<output.count { #expect(output.span[i] == 0) }
			}
		}
	}

	@Test("Unaligned round trips preserve all bytes, including reserved bytes")
	func roundTrips() throws {
		for (type, size) in [(UInt8(1), 148), (2, 92), (3, 64), (4, 16)] {
			let bytes = messageBytes(type: type, count: size)
			for offset in 0..<8 {
				let padded = Array(repeating: UInt8(255), count: offset) + bytes
				let message = try Message(padded.span.extracting(offset...))
				try withTemporaryAllocation(of: UInt8.self, capacity: size + 1) { output in
					output.append(255)
					try message.write(to: &output)
					#expect(output.span[0] == 255)
					expectBytes(output.span.extracting(1...), bytes.span)
				}
			}
		}
	}

	@Test("Insufficient output capacity preserves existing output")
	func failureAtomicity() throws {
		for (type, size) in [(UInt8(1), 148), (2, 92), (3, 64), (4, 16)] {
			let bytes = messageBytes(type: type, count: size)
			let message = try Message(bytes.span)
			for capacity in 1...size {
				withTemporaryAllocation(of: UInt8.self, capacity: capacity) { output in
					output.append(77)
					do throws(MessageError) {
						try message.write(to: &output)
						Issue.record("Undersized output must fail")
					} catch {
						#expect(error == .insufficientCapacity(required: size, available: capacity - 1))
					}
					#expect(output.count == 1)
					#expect(output.span[0] == 77)
				}
			}
		}
	}

	@Test("Owned messages retain snapshots and support field mutation")
	func snapshotAndMutation() throws {
		var bytes = messageBytes(type: 2, count: 92)
		let parsed = try Message(bytes.span)
		bytes[8] = 0
		guard case .handshakeResponse(var value) = parsed else {
			Issue.record("Expected response")
			return
		}
		#expect(value.receiverID.rawValue == 0x0b0a_0908)
		value.senderID = SessionID(.max)
		value.receiverID = SessionID(0)
		value.noise[0] = 255
		value.mac1[15] = 254
		value.mac2[15] = 253
		try withTemporaryAllocation(of: UInt8.self, capacity: 92) { output in
			try Message.handshakeResponse(value).write(to: &output)
			for i in 4..<8 { #expect(output.span[i] == 255) }
			for i in 8..<12 { #expect(output.span[i] == 0) }
			#expect(output.span[12] == 255)
			#expect(output.span[75] == 254)
			#expect(output.span[91] == 253)
		}
	}

	@Test(
		"Transport integer boundaries round trip",
		arguments: [UInt64(0), 1, 0x8000_0000_0000_0000, .max]
	)
	func integerBoundaries(nonce: UInt64) throws {
		let header = TransportDataHeader(receiverID: SessionID(.max), nonce: nonce)
		try withTemporaryAllocation(of: UInt8.self, capacity: 16) { output in
			try Message.transportDataHeader(header).write(to: &output)
			guard case .transportDataHeader(let parsed) = try Message(output.span) else {
				Issue.record("Expected transport header")
				return
			}
			#expect(parsed.receiverID.rawValue == .max)
			#expect(parsed.nonce == nonce)
		}
	}
}

func messageBytes(
	type: UInt8,
	count: Int
) -> [UInt8] {
	var bytes = (0..<count).map { UInt8(truncatingIfNeeded: $0) }
	if !bytes.isEmpty { bytes[0] = type }
	return bytes
}

func expectBytes(
	_ actual: Span<UInt8>,
	_ expected: Span<UInt8>
) {
	#expect(actual.count == expected.count)
	guard actual.count == expected.count else { return }
	for i in actual.indices { #expect(actual[i] == expected[i]) }
}
