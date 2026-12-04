// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import NewCodable

package protocol ControlJSONKey: Hashable {
	static func decodeKey(_ text: String) throws(CodingError.Decoding) -> Self

	var keyText: String { get }
}
extension String: ControlJSONKey {
	package static func decodeKey(_ text: String) throws(CodingError.Decoding) -> Self {
		text
	}

	package var keyText: String { self }
}
extension Int: ControlJSONKey {
	package static func decodeKey(_ text: String) throws(CodingError.Decoding) -> Self {
		try CheckedJSONInteger<Self>.decodeKey(text)
	}

	package var keyText: String { String(self) }
}
extension Int64: ControlJSONKey {
	package static func decodeKey(_ text: String) throws(CodingError.Decoding) -> Self {
		try CheckedJSONInteger<Self>.decodeKey(text)
	}

	package var keyText: String { String(self) }
}

/// Go map keys are case-sensitive. Repeated fields merge the map, but repeated
/// entries decode a fresh value and replace the old one, even for record values.
extension Dictionary: ControlValue where Key: ControlJSONKey, Value: ControlValue {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		var result: Self = [:]
		try result.merge(from: &decoder, context: &context)
		return result
	}

	package mutating func merge<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var ordinal = 0
			try object.decodeEachKeyAndValue { text, decoder throws(CodingError.Decoding) -> Bool in
				let key = try Key.decodeKey(text)
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				if let zero = Self.scalarZero, try decoder.decodeNil() {
					self[key] = zero
				} else {
					self[key] = try Value.decode(from: &decoder, context: &context)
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
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { object throws(CodingError.Encoding) in
			var ordinal = 0
			for (key, value) in self {
				try object.field(key.keyText, value, ordinal: &ordinal, context: &context)
			}
		}
	}
}
