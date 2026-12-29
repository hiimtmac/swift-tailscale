// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import JSONSupport
public import Serialization
package import SerializationJSON

/// Native Control codecs carry one document-local context for exact opaque JSON.
/// The merge operation is used only for repeated fields, never repeated map entries.
package protocol ControlValue {
	static var ignoresFieldNull: Bool { get }

	static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self

	mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError)

	func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError)
}

extension ControlValue {
	package static var ignoresFieldNull: Bool { false }

	package mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		self = try Self.decode(from: decoder, context: &context)
	}
}

package protocol ControlScalar: ControlValue {}
extension ControlScalar {
	package static var ignoresFieldNull: Bool { true }
}

/// A model's schema is explicit and matches Go's Unicode folding without owning
/// incoming key strings. Unknown keys are consumed and validated by JSONIgnoredValue.
package protocol ControlRecordField: DeserializationField, RawRepresentable, Sendable
where RawValue == String {
	static var knownFields: [Self] { get }
	static var fieldIndex: ControlFieldIndex<Self> { get }
	static var unknown: Self { get }
}

extension ControlRecordField {
	package static func field(for key: UTF8Span) throws(DeserializationError) -> Self {
		fieldIndex.field(for: key)
	}

	package func withUTF8Span<T: ~Copyable, E>(
		_ body: (UTF8Span) throws(E) -> T
	) throws(E) -> T {
		try body(ContiguousUTF8(rawValue).utf8Span)
	}

	package func matches(_ key: UTF8Span) -> Bool {
		GoJSONField(rawValue).matches(key)
	}
}

package protocol ControlRecord: ControlValue {
	associatedtype Field: ControlRecordField
	static var decodingDefault: Self { get }

	mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError)

	func encodeFields(
		to encoder: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError)
}

extension ControlRecord {
	package static var ignoresFieldNull: Bool { true }

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		var result = decodingDefault
		try result.merge(from: decoder, context: &context)
		return result
	}

	package mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		if try decoder.deserializeNil() { return }
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field = Field.unknown
			var ordinal = 0
			try object.deserializeEachField { key throws(DeserializationError) in
				field = try key.deserialize(Field.self)
			} andValue: { (value: consuming _) throws(DeserializationError) in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				try decodeField(field, from: value, context: &context)
			}
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serializeDictionary { object throws(SerializationError) in
			try encodeFields(to: &object, context: &context)
		}
	}
}

extension Optional: ControlValue where Wrapped: ControlValue {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeNil() ? nil : Wrapped.decode(from: decoder, context: &context)
	}

	package mutating func merge<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		if try decoder.deserializeNil() {
			self = nil
		} else if var existing = self {
			try existing.merge(from: decoder, context: &context)
			self = existing
		} else {
			self = try Wrapped.decode(from: decoder, context: &context)
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		if let value = self {
			try value.encode(to: encoder, context: &context)
		} else {
			try encoder.serializeNil()
		}
	}
}

extension Array: ControlValue where Element: ControlValue {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeArray { array throws(DeserializationError) in
			var result: [Element] = []
			try array.deserializeEachElement { (value: consuming _) throws(DeserializationError) in
				try context.path.push(result.count)
				defer { context.path.pop() }
				try result.append(Element.decode(from: value, context: &context))
			}
			return result
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serializeArray { array throws(SerializationError) in
			for (index, element) in enumerated() {
				try context.path.pushEncoding(index)
				defer { context.path.pop() }
				try element.encode(to: array.elementSerializer(), context: &context)
			}
		}
	}
}

extension ControlValue {
	/// Null retains an existing scalar/struct value, but resets arrays/maps. Optional
	/// values handle null themselves and merge a present record into its existing value.
	mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		default fallback: @autoclosure () -> Self,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		if try decoder.deserializeNil() {
			if !Self.ignoresFieldNull { self = fallback() }
		} else {
			try merge(from: decoder, context: &context)
		}
	}
}
