// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

package struct Endpoint: Sendable, Equatable {
	package var address: SocketAddressText
	package var type: EndpointType

	package init(
		address: SocketAddressText,
		type: EndpointType = .unknown
	) {
		self.address = address
		self.type = type
	}
}
/// Unknown numeric vocabulary survives newer control servers.
package struct EndpointType: ControlScalar, Sendable, Equatable {
	package let rawValue: Int64

	package init(rawValue: Int64) {
		self.rawValue = rawValue
	}

	package static let unknown = Self(rawValue: 0)
	package static let local = Self(rawValue: 1)
	package static let stun = Self(rawValue: 2)
	package static let portMapped = Self(rawValue: 3)
	package static let stun4LocalPort = Self(rawValue: 4)
	package static let explicitConf = Self(rawValue: 5)

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		let value = try decoder.deserializeNil() ? 0 : CheckedJSONInteger<Int64>.decodeValue(from: decoder)
		return Self(rawValue: value)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(rawValue)
	}
}
