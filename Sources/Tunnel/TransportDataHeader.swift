// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The owned 16-byte prefix only. The caller retains the ciphertext and AEAD tag.
@usableFromInline
package struct TransportDataHeader: Sendable {
	package var reserved: InlineArray<3, UInt8>
	@usableFromInline
	package var receiverID: SessionID
	package var nonce: UInt64

	package init(
		receiverID: SessionID = SessionID(),
		nonce: UInt64 = 0
	) {
		reserved = InlineArray(repeating: 0)
		self.receiverID = receiverID
		self.nonce = nonce
	}

	/// Only Message calls this after checking the discriminator and length.
	init(validated bytes: Span<UInt8>) {
		precondition(bytes.count >= 16)
		reserved = InlineArray { bytes[1 + $0] }
		receiverID = SessionID(bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian)
		nonce = bytes.bytes.load(fromByteOffset: 8, as: UInt64.self).littleEndian
	}

	func append(to output: inout OutputSpan<UInt8>) {
		output.append(MessageType.transportData.rawValue)
		output.appendBytes(reserved.span)
		output.appendLittleEndian(receiverID.rawValue)
		output.appendLittleEndian(UInt32(truncatingIfNeeded: nonce))
		output.appendLittleEndian(UInt32(nonce >> 32))
	}
}
