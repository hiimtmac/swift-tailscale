// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A dispatch hint, never proof of message validity or sender identity.
@usableFromInline
package struct PacketIdent: Equatable, Sendable {
	@usableFromInline
	package enum PacketType: Equatable, Sendable {
		case disco, wireguard, stunBinding, unknown
	}
	// Metadata precedes the tag to avoid packing the return value through a
	// stack temporary on arm64.
	@usableFromInline
	package let geneve: GeneveHeader?
	@usableFromInline
	package let type: PacketType
	package var payloadOffset: Int { geneve == nil ? 0 : 8 }

	@inlinable
	init(
		type: PacketType,
		geneve: GeneveHeader?
	) {
		self.type = type
		self.geneve = geneve
	}

	// Let callers optimize dispatch and discard unused encapsulation metadata.
	@inlinable
	package static func identify(_ bytes: Span<UInt8>) -> Self {
		// Every recognized format is at least eight bytes long.
		guard bytes.count >= 8 else { return Self(type: .unknown, geneve: nil) }
		// Disco's first byte is 0x54. STUN/Geneve require the top two bits to
		// be zero, as do WireGuard's types 1...4, so these paths cannot overlap.
		if bytes[0] & 0xc0 != 0 {
			return Self(type: looksLikeDisco(bytes) ? .disco : .unknown, geneve: nil)
		}
		// A plausible WireGuard prefix has three zero bytes. It cannot also
		// have STUN's binding method byte or either Geneve protocol number.
		if bytes.count >= 16,
			(1...4).contains(bytes.bytes.load(fromByteOffset: 0, as: UInt32.self).littleEndian)
		{
			return Self(type: .wireguard, geneve: nil)
		}
		// Go checks the binding method in addition to the RFC 8489 signature.
		// Length, attributes, transaction ID and integrity remain unchecked.
		if bytes.count >= 20, bytes[1] == 1,
			bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).bigEndian == 0x2112_a442
		{
			return Self(type: .stunBinding, geneve: nil)
		}
		if bytes[1] & 0x3f == 0, bytes[7] == 0 {
			let proto = bytes.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian
			// Go's GeneveProtocolWireGuard (0x7A12) and GeneveProtocolDisco (0x7A11).
			if proto == 0x7a12 || (proto == 0x7a11 && looksLikeDisco(bytes.extracting(8...))) {
				return Self(type: proto == 0x7a11 ? .disco : .wireguard, geneve: GeneveHeader(bytes))
			}
		}
		// Both unknown and plausible traffic reach WireGuard's validating receiver.
		return Self(type: .unknown, geneve: nil)
	}

	@inlinable
	static func looksLikeDisco(_ bytes: Span<UInt8>) -> Bool {
		// Disco magic "TS💬" (6 bytes), then the 32-byte sender key.
		bytes.count >= 38
			&& bytes.bytes.load(fromByteOffset: 0, as: UInt32.self).bigEndian == 0x5453_f09f
			&& bytes.bytes.load(fromByteOffset: 4, as: UInt16.self).bigEndian == 0x92ac
	}
}
