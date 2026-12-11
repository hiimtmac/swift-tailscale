// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

package struct NodeIDMap<Value: ControlValue & Sendable>: ControlValue, Sendable {
	package var values: [Int64: Value] = [:]

	package init() {}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		var result = Self()
		try result.merge(from: decoder, context: &context)
		return result
	}

	package mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		if try decoder.deserializeNil() {
			values = [:]
			return
		}
		try values.merge(from: decoder, context: &context)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try values.encode(to: encoder, context: &context)
	}
}
