// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An owned 148-byte initiation. Noise and MAC fields are opaque ciphertext/authenticators.
@usableFromInline
package struct HandshakeInitiation: Sendable {
	package var reserved: InlineArray<3, UInt8>
	package var senderID: SessionID
	package var noise: InlineArray<108, UInt8>
	package var mac1: InlineArray<16, UInt8>
	package var mac2: InlineArray<16, UInt8>

	package init(senderID: SessionID = SessionID()) {
		reserved = InlineArray(repeating: 0)
		noise = InlineArray(repeating: 0)
		mac1 = InlineArray(repeating: 0)
		mac2 = InlineArray(repeating: 0)
		self.senderID = senderID
	}

	/// Only Message calls this after checking the discriminator and length.
	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == 148)
		reserved = InlineArray { bytes[1 + $0] }
		senderID = SessionID(bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian)
		noise = InlineArray { bytes[8 + $0] }
		mac1 = InlineArray { bytes[116 + $0] }
		mac2 = InlineArray { bytes[132 + $0] }
	}

	func append(to output: inout OutputSpan<UInt8>) {
		output.append(MessageType.handshakeInitiation.rawValue)
		output.appendBytes(reserved.span)
		output.appendLittleEndian(senderID.rawValue)
		output.appendBytes(noise.span)
		output.appendBytes(mac1.span)
		output.appendBytes(mac2.span)
	}
}
