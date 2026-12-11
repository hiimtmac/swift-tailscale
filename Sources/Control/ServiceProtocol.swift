// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

package struct ServiceProtocol: ControlScalar, Equatable, Sendable {
	package let rawValue: String

	package init(_ rawValue: String) {
		self.rawValue = rawValue
	}

	package static let tcp = Self("tcp")
	package static let udp = Self("udp")
	package static let peerAPI4 = Self("peerapi4")
	package static let peerAPI6 = Self("peerapi6")
	package static let peerAPIDNSProxy = Self("peerapi-dns-proxy")

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try Self(decoder.deserialize(String.self))
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(rawValue)
	}
}
