// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Noise

/// An owned 1,348-byte hybrid initiation: the 148-byte initiation's fields with
/// a sealed 1,184-byte ML-KEM-768 encapsulation key after the ephemeral key.
/// The Noise fields live on the heap, so ``Message`` stays small.
@usableFromInline
package struct HybridHandshakeInitiation: Sendable {
	package static var size: Int { 1348 }
	// Less the 8-byte header and 32-byte MAC trailer.
	package static var noiseSize: Int { size - 40 }

	package var reserved: InlineArray<3, UInt8>
	package var senderID: SessionID
	package var noise: [UInt8]
	package var mac1: InlineArray<16, UInt8>
	package var mac2: InlineArray<16, UInt8>

	package init(senderID: SessionID = SessionID()) {
		reserved = InlineArray(repeating: 0)
		noise = Array(repeating: 0, count: Self.noiseSize)
		mac1 = InlineArray(repeating: 0)
		mac2 = InlineArray(repeating: 0)
		self.senderID = senderID
	}

	/// Only Message calls this after checking the discriminator and length.
	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == Self.size)
		reserved = InlineArray { bytes[1 + $0] }
		senderID = SessionID(bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian)
		noise = Array(repeating: 0, count: Self.noiseSize)
		for index in noise.indices { noise[index] = bytes[8 + index] }
		mac1 = InlineArray { bytes[Self.size - 32 + $0] }
		mac2 = InlineArray { bytes[Self.size - 16 + $0] }
	}

	/// Whether the sender marked this as a retried attempt (see ``HandshakeRetry``).
	package var isRetry: Bool { HandshakeRetry.isMarked(reserved) }

	func append(to output: inout OutputSpan<UInt8>) {
		output.append(MessageType.handshakeInitiation.rawValue)
		output.appendBytes(reserved.span)
		output.appendLittleEndian(senderID.rawValue)
		output.appendBytes(noise.span)
		output.appendBytes(mac1.span)
		output.appendBytes(mac2.span)
	}
}

/// An owned 1,196-byte hybrid response: the 92-byte response's fields with a
/// sealed 1,088-byte ML-KEM-768 ciphertext before the empty payload.
@usableFromInline
package struct HybridHandshakeResponse: Sendable {
	package static var size: Int { 1196 }
	// Less the 12-byte header and 32-byte MAC trailer.
	package static var noiseSize: Int { size - 44 }

	package var reserved: InlineArray<3, UInt8>
	package var senderID: SessionID
	@usableFromInline
	package var receiverID: SessionID
	package var noise: [UInt8]
	package var mac1: InlineArray<16, UInt8>
	package var mac2: InlineArray<16, UInt8>

	package init(
		senderID: SessionID = SessionID(),
		receiverID: SessionID = SessionID()
	) {
		reserved = InlineArray(repeating: 0)
		noise = Array(repeating: 0, count: Self.noiseSize)
		mac1 = InlineArray(repeating: 0)
		mac2 = InlineArray(repeating: 0)
		self.senderID = senderID
		self.receiverID = receiverID
	}

	/// Only Message calls this after checking the discriminator and length.
	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == Self.size)
		reserved = InlineArray { bytes[1 + $0] }
		senderID = SessionID(bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian)
		receiverID = SessionID(bytes.bytes.load(fromByteOffset: 8, as: UInt32.self).littleEndian)
		noise = Array(repeating: 0, count: Self.noiseSize)
		for index in noise.indices { noise[index] = bytes[12 + index] }
		mac1 = InlineArray { bytes[Self.size - 32 + $0] }
		mac2 = InlineArray { bytes[Self.size - 16 + $0] }
	}

	package var isRetry: Bool { HandshakeRetry.isMarked(reserved) }

	func append(to output: inout OutputSpan<UInt8>) {
		output.append(MessageType.handshakeResponse.rawValue)
		output.appendBytes(reserved.span)
		output.appendLittleEndian(senderID.rawValue)
		output.appendLittleEndian(receiverID.rawValue)
		output.appendBytes(noise.span)
		output.appendBytes(mac1.span)
		output.appendBytes(mac2.span)
	}
}

/// tailscale/wireguard-go marks a retried hybrid handshake in the top bit of
/// the little-endian type field (`handshakeRetryMask`), the high bit of the
/// last reserved byte. It is a routing hint without cryptographic assurance:
/// Go mirrors retried hybrid initiations to DERP because a direct path's MTU
/// may not carry them. Go sets it only on hybrid messages and ignores it on
/// receive; this endpoint accepts it on handshake messages only.
package enum HandshakeRetry {
	static func isMarked(_ reserved: InlineArray<3, UInt8>) -> Bool { reserved[2] & 0x80 != 0 }

	/// Whether `packet` is a hybrid initiation marked as a retry.
	package static func isMarkedHybridInitiation(_ packet: Span<UInt8>) -> Bool {
		packet.count == HybridHandshakeInitiation.size && packet[0] == MessageType.handshakeInitiation.rawValue
			&& packet[3] & 0x80 != 0
	}
}
