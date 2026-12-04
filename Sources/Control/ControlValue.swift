// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
public import NewCodable

/// Native Control codecs carry one document-local context for exact opaque JSON.
/// The merge operation is used only for repeated fields, never repeated map entries.
package protocol ControlValue {
	static var ignoresFieldNull: Bool { get }

	static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self

	mutating func merge<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding)

	func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding)
}

extension ControlValue {
	package static var ignoresFieldNull: Bool { false }

	package mutating func merge<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		self = try Self.decode(from: &decoder, context: &context)
	}
}

package protocol ControlScalar: ControlValue {}
extension ControlScalar {
	package static var ignoresFieldNull: Bool { true }
}

/// A model's schema is explicit and matches Go's Unicode folding without owning
/// incoming key strings. Unknown keys are consumed and validated by JSONIgnoredValue.
package protocol ControlRecordField: DecodingField, RawRepresentable, Sendable
where RawValue == String {
	static var knownFields: [Self] { get }
	static var fieldIndex: ControlFieldIndex<Self> { get }
	static var unknown: Self { get }
}

extension ControlRecordField {
	package static func field(for key: UTF8Span) throws(CodingError.Decoding) -> Self {
		fieldIndex.field(for: key)
	}

	package func withUTF8Span<T: ~Copyable, E>(
		_ body: (UTF8Span) throws(E) -> T
	) throws(E) -> T {
		try body(rawValue.utf8Span)
	}

	package func matches(_ key: UTF8Span) -> Bool {
		GoJSONField(rawValue).matches(key)
	}
}

package protocol ControlRecord: ControlValue {
	associatedtype Field: ControlRecordField
	static var decodingDefault: Self { get }

	mutating func decodeField<D: JSONDecoderProtocol & ~Escapable>(
		_ field: Field,
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding)

	func encodeFields(
		to encoder: inout JSONDirectEncoder.DictionaryEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding)
}

extension ControlRecord {
	package static var ignoresFieldNull: Bool { true }

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		var result = decodingDefault
		try result.merge(from: &decoder, context: &context)
		return result
	}

	package mutating func merge<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		if try decoder.decodeNil() { return }
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var field = Field.unknown
			var ordinal = 0
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field = try key.decode(Field.self)
			} andValue: { value throws(CodingError.Decoding) in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				try decodeField(field, from: &value, context: &context)
			}
		}
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { object throws(CodingError.Encoding) in
			try encodeFields(to: &object, context: &context)
		}
	}
}

extension Optional: ControlValue where Wrapped: ControlValue {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeNil() ? nil : Wrapped.decode(from: &decoder, context: &context)
	}

	package mutating func merge<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		if try decoder.decodeNil() {
			self = nil
		} else if var existing = self {
			try existing.merge(from: &decoder, context: &context)
			self = existing
		} else {
			self = try Wrapped.decode(from: &decoder, context: &context)
		}
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		if let value = self {
			try value.encode(to: &encoder, context: &context)
		} else {
			try encoder.encodeNil()
		}
	}
}

extension Array: ControlValue where Element: ControlValue {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeArray { array throws(CodingError.Decoding) in
			var result: [Element] = []
			try array.decodeEachElement { value throws(CodingError.Decoding) in
				try context.path.push(result.count)
				defer { context.path.pop() }
				try result.append(Element.decode(from: &value, context: &context))
			}
			return result
		}
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeArray { array throws(CodingError.Encoding) in
			for (index, element) in enumerated() {
				try context.path.pushEncoding(index)
				defer { context.path.pop() }
				try array.encodeElement { value throws(CodingError.Encoding) in
					try element.encode(to: &value, context: &context)
				}
			}
		}
	}
}

extension ControlValue {
	/// Null retains an existing scalar/struct value, but resets arrays/maps. Optional
	/// values handle null themselves and merge a present record into its existing value.
	mutating func decodeField<D: JSONDecoderProtocol & ~Escapable>(
		default fallback: @autoclosure () -> Self,
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		if try decoder.decodeNil() {
			if !Self.ignoresFieldNull { self = fallback() }
		} else {
			try merge(from: &decoder, context: &context)
		}
	}
}
