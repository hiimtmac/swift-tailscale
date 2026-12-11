// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

package struct CapabilityMap: ControlValue, Sendable, Equatable {
	package var values: [String: [RawJSON]]

	package init(_ values: [String: [RawJSON]] = [:]) {
		self.values = values
	}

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
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var ordinal = 0
			try object.deserializeEachKeyAndValue {
				(key: String, value: consuming _) throws(DeserializationError) -> Bool in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				values[key] = try [RawJSON]?.decode(from: value, context: &context) ?? []
				return false
			}
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try values.encode(to: encoder, context: &context)
	}
}
