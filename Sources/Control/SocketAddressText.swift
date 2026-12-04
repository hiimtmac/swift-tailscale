// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NewCodable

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
		try self.init(bytes: text.utf8Span.span)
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

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeString(SocketAddressTextVisitor())
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(text)
	}
}

private struct SocketAddressTextVisitor: DecodingStringVisitor {
	typealias DecodedValue = SocketAddressText

	func visitUTF8Bytes(_ text: UTF8Span) throws(CodingError.Decoding) -> SocketAddressText {
		do { return try SocketAddressText(bytes: text.span) } catch {
			throw .init(kind: .dataCorrupted)
		}
	}
}
