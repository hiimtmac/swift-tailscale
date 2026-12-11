// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

/// Historical signature schemes use Go's TextMarshaler spellings on the wire.
package enum SignatureType: String, ControlScalar, Sendable {
	case none = "signature-none"
	case unknown = "signature-unknown"
	case v1 = "signature-v1"
	case v2 = "signature-v2"

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		let text = try decoder.deserialize(String.self)
		// Preserve Go UnmarshalText's fallback for unrecognized legacy names.
		return Self(rawValue: text) ?? (text.hasPrefix("signature-unknown(") ? .unknown : .none)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(rawValue)
	}
}
