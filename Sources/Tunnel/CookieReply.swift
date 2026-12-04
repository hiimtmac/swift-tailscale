// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An owned 64-byte anti-denial-of-service reply. Authentication belongs to the handshake layer.
@usableFromInline
package struct CookieReply: Sendable {
	package var reserved: InlineArray<3, UInt8>
	@usableFromInline
	package var receiverID: SessionID
	package var nonce: InlineArray<24, UInt8>
	package var cookieSealed: InlineArray<32, UInt8>

	package init(receiverID: SessionID = SessionID()) {
		reserved = InlineArray(repeating: 0)
		nonce = InlineArray(repeating: 0)
		cookieSealed = InlineArray(repeating: 0)
		self.receiverID = receiverID
	}

	/// Only Message calls this after checking the discriminator and length.
	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count == 64)
		reserved = InlineArray { bytes[1 + $0] }
		receiverID = SessionID(bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian)
		nonce = InlineArray { bytes[8 + $0] }
		cookieSealed = InlineArray { bytes[32 + $0] }
	}

	func append(to output: inout OutputSpan<UInt8>) {
		output.append(MessageType.cookieReply.rawValue)
		output.appendBytes(reserved.span)
		output.appendLittleEndian(receiverID.rawValue)
		output.appendBytes(nonce.span)
		output.appendBytes(cookieSealed.span)
	}
}
