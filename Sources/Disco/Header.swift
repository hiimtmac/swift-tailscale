// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Keys

/// Unencrypted wrapper fields. A valid header does not authenticate its sender.
@usableFromInline
package struct Header: Sendable {
	// 6-byte magic, 32-byte sender key, 24-byte nonce.
	@usableFromInline
	package static let byteCount = 62
	// Go disco.Magic: "TS" and the UTF-8 speech-balloon emoji.
	package static var magic: InlineArray<6, UInt8> { [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] }
	@usableFromInline
	package let senderPublicKey: DiscoPublicKey
	@usableFromInline
	package let nonce: InlineArray<24, UInt8>

	@inlinable
	package init(
		senderPublicKey: DiscoPublicKey,
		nonce: InlineArray<24, UInt8>
	) {
		self.senderPublicKey = senderPublicKey
		self.nonce = nonce
	}

	/// Reads the fixed prefix, leaving any following bytes with the caller.
	@usableFromInline
	package init(_ bytes: Span<UInt8>) throws(WireError) {
		guard bytes.count >= Self.byteCount else { throw .tooShort }
		guard Self.isDiscoMessage(bytes) else { throw .wrongMagic }
		senderPublicKey = DiscoPublicKey(bytes: InlineArray { bytes[6 + $0] })
		nonce = InlineArray { bytes[38 + $0] }
	}

	package static func isDiscoMessage(_ bytes: Span<UInt8>) -> Bool {
		guard bytes.count >= byteCount else { return false }
		for i in 0..<6 where bytes[i] != magic[i] { return false }
		return true
	}

	package func write(to output: inout OutputSpan<UInt8>) throws(WireError) {
		try output.requireCapacity(Self.byteCount)
		output.appendBytes(Self.magic.span)
		output.appendBytes(senderPublicKey.bytes)
		output.appendBytes(nonce.span)
	}
}
