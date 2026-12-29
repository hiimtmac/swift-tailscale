// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import BART
public import Serialization
package import SerializationJSON

package struct IPPrefixText: ControlValue, Equatable, Sendable {
	package let ip: IPAddressText
	package let length: UInt8

	package init(
		ip: IPAddressText,
		length: UInt8
	) {
		precondition(length <= ip.bitCount && ip.zone.isEmpty)
		self.ip = ip
		self.length = length
	}

	package init(_ text: String) throws(ControlJSONError) {
		try self.init(bytes: ContiguousUTF8(text).utf8Span.span)
	}

	fileprivate init(bytes: Span<UInt8>) throws(ControlJSONError) {
		var separator = 0
		while separator < bytes.count, bytes[separator] != 47 { separator += 1 }  // 47: '/'.
		guard separator < bytes.count else { throw .invalidJSON }
		let digits = bytes.extracting((separator + 1)...)
		// Go netip.Prefix's Control wire spelling permits /0, but no leading zeroes.
		// Ports have a different grammar, so keep this check out of the shared reader.
		guard digits.count == 1 || (!digits.isEmpty && digits[0] != 48) else {
			throw .invalidJSON
		}
		let length = try IPAddressText.parseControlAddressDecimal(digits)
		let ip = try IPAddressText(bytes: bytes.extracting(..<separator))
		guard length <= ip.bitCount, ip.zone.isEmpty else { throw .invalidJSON }
		self.init(ip: ip, length: UInt8(length))
	}

	package var prefix: IPPrefix { IPPrefix(ip.address, length: length) }
	package var truncated: Self {
		let bits = ip.bitCount - Int(length)
		let number: UInt128 = bits == 128 ? 0 : (ip.number >> bits) << bits
		return Self(ip: IPAddressText(number: number, isIPv4: ip.isIPv4), length: length)
	}
	package var text: String { "\(ip.text)/\(length)" }

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeString(IPPrefixTextVisitor())
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}

private struct IPPrefixTextVisitor: DeserializationStringVisitor {
	typealias DeserializedValue = IPPrefixText

	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) -> IPPrefixText {
		do { return try IPPrefixText(bytes: text.span) } catch {
			throw .dataCorrupted()
		}
	}
}
