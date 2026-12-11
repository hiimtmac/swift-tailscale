// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

/// Use with @SerializeBy to retain ordinary integer properties in generated codecs.
package struct CheckedJSONIntegerStrategy<Value: FixedWidthInteger & JSONSerializable & JSONDeserializable & Sendable>:
	JSONSerializationStrategy, JSONDeserializationStrategy
{
	package init() {}

	package func deserialize(
		from decoder: consuming some JSONDeserializerProtocol & ~Copyable & ~Escapable
	) throws(DeserializationError) -> Value {
		try CheckedJSONInteger<Value>.decodeValue(from: decoder)
	}

	package func serialize(
		_ value: borrowing Value,
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
	) throws(SerializationError) {
		try value.serialize(to: encoder)
	}
}
