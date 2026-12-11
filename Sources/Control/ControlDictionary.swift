// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

package protocol ControlJSONKey: Hashable {
	static func decodeKey(_ text: String) throws(DeserializationError) -> Self

	var keyText: String { get }
}
extension String: ControlJSONKey {
	package static func decodeKey(_ text: String) throws(DeserializationError) -> Self {
		text
	}

	package var keyText: String { self }
}
extension Int: ControlJSONKey {
	package static func decodeKey(_ text: String) throws(DeserializationError) -> Self {
		try CheckedJSONInteger<Self>.decodeKey(text)
	}

	package var keyText: String { String(self) }
}
extension Int64: ControlJSONKey {
	package static func decodeKey(_ text: String) throws(DeserializationError) -> Self {
		try CheckedJSONInteger<Self>.decodeKey(text)
	}

	package var keyText: String { String(self) }
}

/// Go map keys are case-sensitive. Repeated fields merge the map, but repeated
/// entries decode a fresh value and replace the old one, even for record values.
extension Dictionary: ControlValue where Key: ControlJSONKey, Value: ControlValue {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		var result: Self = [:]
		try result.merge(from: decoder, context: &context)
		return result
	}

	package mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var ordinal = 0
			try object.deserializeEachKeyAndValue {
				(text: String, decoder: consuming _) throws(DeserializationError) -> Bool in
				let key = try Key.decodeKey(text)
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				if let zero = Self.scalarZero, try decoder.deserializeNil() {
					self[key] = zero
				} else {
					self[key] = try Value.decode(from: decoder, context: &context)
				}
				return false
			}
		}
	}

	private static var scalarZero: Value? {
		if Value.self == Bool.self { return false as? Value }
		if Value.self == Double.self { return 0.0 as? Value }
		return nil
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serializeDictionary { object throws(SerializationError) in
			var ordinal = 0
			for (key, value) in self {
				try object.field(key.keyText, value, ordinal: &ordinal, context: &context)
			}
		}
	}
}
