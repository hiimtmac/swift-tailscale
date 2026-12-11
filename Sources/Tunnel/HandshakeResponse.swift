// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An owned 92-byte response, including the encrypted empty Noise payload.
@usableFromInline
package struct HandshakeResponse: Sendable {
	package var reserved: InlineArray<3, UInt8>
	package var senderID: SessionID
	@usableFromInline
	package var receiverID: SessionID
	package var noise: InlineArray<48, UInt8>
	package var mac1: InlineArray<16, UInt8>
	package var mac2: InlineArray<16, UInt8>

	package init(
		senderID: SessionID = SessionID(),
		receiverID: SessionID = SessionID()
	) {
		reserved = InlineArray(repeating: 0)
		noise = InlineArray(repeating: 0)
		mac1 = InlineArray(repeating: 0)
		mac2 = InlineArray(repeating: 0)
		self.senderID = senderID
		self.receiverID = receiverID
	}

	/// Only Message calls this after checking the discriminator and length.
	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == 92)
		reserved = InlineArray { bytes[1 + $0] }
		senderID = SessionID(bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian)
		receiverID = SessionID(bytes.bytes.load(fromByteOffset: 8, as: UInt32.self).littleEndian)
		noise = InlineArray { bytes[12 + $0] }
		mac1 = InlineArray { bytes[60 + $0] }
		mac2 = InlineArray { bytes[76 + $0] }
	}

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
