// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// Pure codec: constructing a request never opens or owns a socket.
/// See <doc:STUNMessages>.
package enum STUN {
	/// Decodes a binding success reply under Go's receive policy (reference difference S1).
	///
	/// Trailing datagram bytes are ignored; every declared attribute and its
	/// four-byte padding must fit. Unknown attributes, including a reply's
	/// fingerprint and integrity, are skipped. The rules are listed in
	/// <doc:STUNMessages#Accepting-a-reply>.
	package static func decode(_ bytes: Span<UInt8>) throws(STUNError) -> STUNResponse {
		guard bytes.count >= 20, bytes[0] & 0xc0 == 0,
			bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).bigEndian == 0x2112_a442
		else { throw .notSTUN }
		// 0x0101: binding success response.
		guard bytes[0] == 1, bytes[1] == 1 else { throw .notSuccessResponse }
		let length = Int(bytes.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian)
		guard length <= bytes.count - 20 else { throw .malformedAttributes }
		let end = 20 + length
		var offset = 20
		var xorAddress: (number: UInt128, port: UInt16, isIPv4: Bool)?
		var fallback: (number: UInt128, port: UInt16, isIPv4: Bool)?
		while offset < end {
			guard end - offset >= 4 else { throw .malformedAttributes }
			let kind = bytes.bytes.load(fromByteOffset: offset, as: UInt16.self).bigEndian
			let count = Int(bytes.bytes.load(fromByteOffset: offset + 2, as: UInt16.self).bigEndian)
			offset += 4
			let padded = (count + 3) & ~3
			guard padded <= end - offset else { throw .malformedAttributes }
			// MAPPED-ADDRESS (0x0001), XOR-MAPPED-ADDRESS (0x0020) and its pre-RFC 5389 code (0x8020).
			if kind == 1 || kind == 0x20 || kind == 0x8020 {
				let value = bytes.extracting(offset..<(offset + count))
				let address = try address(value, xor: kind != 1, mask: bytes.extracting(4..<20))
				if kind == 1 { fallback = address } else { xorAddress = address }
			}
			offset += padded
		}
		guard let address = xorAddress ?? fallback else { throw .missingAddress }
		return STUNResponse(
			transaction: STUNTransactionID(bytes: InlineArray { bytes[8 + $0] }),
			address: SocketAddressText(
				ip: IPAddressText(number: address.number, isIPv4: address.isIPv4),
				port: address.port
			)
		)
	}

	private static func address(
		_ bytes: Span<UInt8>,
		xor: Bool,
		mask: Span<UInt8>
	) throws(STUNError) -> (number: UInt128, port: UInt16, isIPv4: Bool) {
		guard bytes.count >= 4 else { throw .malformedAttributes }
		let count: Int
		switch bytes[1] {
		case 1: count = 4
		case 2: count = 16
		default: throw .malformedAttributes
		}
		guard bytes.count - 4 >= count else { throw .malformedAttributes }
		// RFC 8489 §14.2: X-Port XORs the magic cookie's top 16 bits.
		let port = bytes.bytes.load(fromByteOffset: 2, as: UInt16.self).bigEndian ^ (xor ? 0x2112 : 0)
		var number: UInt128 = 0
		for i in 0..<count { number = number << 8 | UInt128(bytes[4 + i] ^ (xor ? mask[i] : 0)) }
		// An IPv4-mapped IPv6 address (::ffff:0:0/96) counts as IPv4.
		return (number, port, count == 4 || number >> 32 == 0xffff)
	}

	/// The 40-byte binding request: header, SOFTWARE `tailnode` and FINGERPRINT.
	package static func request(transaction: STUNTransactionID) -> InlineArray<40, UInt8> {
		var bytes: InlineArray<40, UInt8> = [
			0, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			0x80, 0x22, 0, 8, 0x74, 0x61, 0x69, 0x6c, 0x6e, 0x6f, 0x64, 0x65,
			0x80, 0x28, 0, 4, 0, 0, 0, 0,
		]
		for i in 0..<12 { bytes[8 + i] = transaction.bytes[i] }
		var crc: UInt32 = .max
		for i in 0..<32 { crc = (crc >> 8) ^ crcTable[Int(UInt8(truncatingIfNeeded: crc) ^ bytes[i])] }
		// RFC 8489 §14.7: CRC-32 of the preceding 32 bytes, XOR "STUN".
		let fingerprint = ~crc ^ 0x5354_554e
		for i in 0..<4 { bytes[36 + i] = UInt8(truncatingIfNeeded: fingerprint >> ((3 - i) * 8)) }
		return bytes
	}

	private static let crcTable = InlineArray<256, UInt32> { index in
		var value = UInt32(index)
		for _ in 0..<8 { value = (value >> 1) ^ (value & 1 == 0 ? 0 : 0xedb8_8320) }
		return value
	}
}
