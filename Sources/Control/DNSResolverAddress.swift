// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

package enum DNSResolverAddress: ControlScalar, Sendable, Equatable {
	case other(String)
	case plaintext(SocketAddressText)
	case https(String)
	case httpWireguard(String)
	case tls(String)

	package init(_ text: String) throws(ControlJSONError) {
		if text.hasPrefix("https://") {
			self = .https(text)
		} else if text.hasPrefix("http://") {
			self = .httpWireguard(text)
		} else if text.hasPrefix("tls://") {
			self = .tls(text)
		} else if let ip = try? IPAddressText(text) {
			self = .plaintext(SocketAddressText(ip: ip, port: 53))
		} else {
			if let address = try? SocketAddressText(text) {
				self = .plaintext(address)
			} else {
				self = .other(text)
			}
		}
	}

	package var text: String {
		switch self {
		case .plaintext(let address): address.port == 53 ? address.ip.text : address.text
		case .https(let text), .httpWireguard(let text), .tls(let text), .other(let text): text
		}
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		do { return try Self(decoder.deserialize(String.self)) } catch {
			throw .dataCorrupted()
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}
