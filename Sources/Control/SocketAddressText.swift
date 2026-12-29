// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
public import Serialization
package import SerializationJSON

package struct SocketAddressText: ControlValue, Equatable, Sendable {
	package let ip: IPAddressText
	package let port: UInt16

	package init(
		ip: IPAddressText,
		port: UInt16
	) {
		self.ip = ip
		self.port = port
	}

	package init(_ text: String) throws(ControlJSONError) {
		try self.init(bytes: ContiguousUTF8(text).utf8Span.span)
	}

	fileprivate init(bytes: Span<UInt8>) throws(ControlJSONError) {
		var separator = bytes.count
		while separator > 0, bytes[separator - 1] != 58 { separator -= 1 }  // 58: the last ':'.
		guard separator > 0 else { throw .invalidJSON }
		let port = try IPAddressText.parseControlAddressDecimal(bytes.extracting(separator...))
		let address = bytes.extracting(..<(separator - 1))
		if address.count >= 2, address[0] == 91, address[address.count - 1] == 93 {  // 91 '[' and 93 ']' bracket IPv6.
			let ip = try IPAddressText(bytes: address.extracting(1..<(address.count - 1)))
			guard !ip.isIPv4 else { throw .invalidJSON }
			self.init(ip: ip, port: port)
		} else {
			let ip = try IPAddressText(bytes: address)
			guard ip.isIPv4 else { throw .invalidJSON }
			self.init(ip: ip, port: port)
		}
	}

	package var text: String { ip.isIPv4 ? "\(ip.text):\(port)" : "[\(ip.text)]:\(port)" }

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeString(SocketAddressTextVisitor())
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}

private struct SocketAddressTextVisitor: DeserializationStringVisitor {
	typealias DeserializedValue = SocketAddressText

	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) -> SocketAddressText {
		do { return try SocketAddressText(bytes: text.span) } catch {
			throw .dataCorrupted()
		}
	}
}
