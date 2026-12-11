// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import CryptoPrimitives
import Keys
import Tunnel

extension ParserFuzz {
	private static let handshakeKey = try! NodePrivateKey(bytes: InlineArray(repeating: 9))

	static func tunnel(_ bytes: Span<UInt8>) {
		transportSession(bytes)
		// Exercise authenticated parsing as well as the structural format parser.
		// Re-MAC arbitrary Noise fields so the fuzzer can pass the cheap MAC gate.
		if bytes.count == 148 {
			var candidate = InlineArray<148, UInt8> { bytes[$0] }
			candidate[0] = 1
			let sender = MACSender(peerKey: handshakeKey.publicKey, clock: SuspendingClock())
			do {
				var output = candidate.mutableSpan
				sender.writeMACs(to: &output)
			}
			_ = try? ReceivedHandshake(packet: candidate.span, staticKey: handshakeKey)
		}
		if bytes.count == 1348 {
			// The hybrid initiation's Noise and ML-KEM parsing behind the same gate.
			var candidate = [UInt8](repeating: 0, count: 1348)
			for index in bytes.indices { candidate[index] = bytes[index] }
			candidate[0] = 1
			let sender = MACSender(peerKey: handshakeKey.publicKey, clock: SuspendingClock())
			do {
				var output = candidate.mutableSpan
				sender.writeMACs(to: &output)
			}
			_ = try? ReceivedHandshake(packet: candidate.span, staticKey: handshakeKey)
		}
		if bytes.count == 64, let message = try? Message(bytes), case .cookieReply(let reply) = message {
			var sender = MACSender(peerKey: handshakeKey.publicKey, clock: SuspendingClock())
			sender.receiveCookie(reply, handshakeMAC: InlineArray(repeating: 0))
		}
		let type = bytes.isEmpty ? 0 : bytes[0]
		let accepted =
			(type == 1 && (bytes.count == 148 || bytes.count == 1348))
			|| (type == 2 && (bytes.count == 92 || bytes.count == 1196))
			|| (type == 3 && bytes.count == 64) || (type == 4 && bytes.count >= 16)
		do throws(MessageError) {
			let message = try Message(bytes)
			precondition(accepted)
			precondition(message.messageType.rawValue == type)
			let size = type == 4 ? 16 : bytes.count
			precondition(message.encodedSize == size)
			switch message {
			case .handshakeInitiation(let value):
				precondition(value.senderID.rawValue == littleDword(bytes, 4))
				precondition(message.receiverID == nil)
			case .handshakeResponse(let value):
				precondition(value.senderID.rawValue == littleDword(bytes, 4))
				precondition(value.receiverID.rawValue == littleDword(bytes, 8))
				precondition(message.receiverID == value.receiverID)
			case .hybridHandshakeInitiation(let value):
				precondition(value.senderID.rawValue == littleDword(bytes, 4))
				precondition(message.receiverID == nil)
			case .hybridHandshakeResponse(let value):
				precondition(value.senderID.rawValue == littleDword(bytes, 4))
				precondition(value.receiverID.rawValue == littleDword(bytes, 8))
				precondition(message.receiverID == value.receiverID)
			case .cookieReply(let value):
				precondition(value.receiverID.rawValue == littleDword(bytes, 4))
				precondition(message.receiverID == value.receiverID)
			case .transportDataHeader(let value):
				precondition(value.receiverID.rawValue == littleDword(bytes, 4))
				precondition(message.receiverID == value.receiverID)
				let nonce = UInt64(littleDword(bytes, 8)) | UInt64(littleDword(bytes, 12)) << 32
				precondition(value.nonce == nonce)
			}
			withTemporaryAllocation(of: UInt8.self, capacity: 1348) { output in
				do throws(MessageError) {
					try message.write(to: &output)
				} catch {
					preconditionFailure("A validated header fits in 1,348 bytes")
				}
				equal(output.span, bytes.extracting(..<size))
			}
		} catch {
			precondition(!accepted)
		}
	}

	private static func transportSession(_ bytes: Span<UInt8>) {
		// Keep the allocation bounded by ParserFuzz's 65,535-byte input cap.
		var packet = UniqueArray<UInt8>()
		for i in bytes.indices { packet.append(bytes[i]) }
		var receive = ReceiveSession(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
			id: SessionID(2),
			clock: SuspendingClock()
		)
		var succeeded = false
		do {
			var mutable = packet.mutableSpan
			do {
				let plaintext = try receive.decrypt(inPlace: &mutable)
				precondition(plaintext == 16..<(bytes.count - 16))
				precondition(bytes.count >= 32 && bytes[0] == 4 && littleDword(bytes, 4) == 2)
				succeeded = true
			} catch {
				equal(mutable.span, bytes)
			}
		}
		if succeeded {
			// Restore the ciphertext to prove the accepted counter cannot be replayed.
			for i in bytes.indices { packet[i] = bytes[i] }
			var mutable = packet.mutableSpan
			do {
				_ = try receive.decrypt(inPlace: &mutable)
				preconditionFailure("Authenticated replay accepted")
			} catch {
				precondition(error == .replayedCounter)
			}
			equal(mutable.span, bytes)
		}
	}

	private static func littleDword(
		_ bytes: Span<UInt8>,
		_ offset: Int
	) -> UInt32 {
		UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8
			| UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
	}
}
