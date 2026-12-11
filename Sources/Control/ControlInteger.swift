// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Serialization
import SerializationJSON

/// Array elements whose existing Go policy maps null to the numeric zero value.
struct ControlInteger<Value: FixedWidthInteger & JSONSerializable & JSONDeserializable & Sendable>: ControlValue {
	let value: Value

	init(_ value: Value) {
		self.value = value
	}

	static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try Self(decoder.deserializeNil() ? 0 : CheckedJSONInteger<Value>.decodeValue(from: decoder))
	}

	func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try value.serialize(to: encoder)
	}
}
