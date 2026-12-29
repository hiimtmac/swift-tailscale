// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Serialization
public import SerializationJSON

// Preserve Go integer spelling and key rules: swift-serialization's own integer
// decoding retries fractions and exponents as a Double (1.0 and 1e2 decode), which
// Go and serde_json reject. The pinned provider still owns the checked conversion.
package struct CheckedJSONInteger<Value: FixedWidthInteger & JSONSerializable & JSONDeserializable & Sendable>:
	JSONDeserializable, JSONSerializable, Equatable, Sendable
{
	package let value: Value

	package init(_ value: Value) {
		self.value = value
	}

	package static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		try Self(decodeValue(from: decoder))
	}

	// Keep integer decoding specialized across the package module boundary: the
	// generic path was measured substantially slower (`GoJSONPolicy.md`, Integers).
	@specialized(where Value == Int, D == JSONParserDeserializer)
	@specialized(where Value == Int8, D == JSONParserDeserializer)
	@specialized(where Value == Int16, D == JSONParserDeserializer)
	@specialized(where Value == Int32, D == JSONParserDeserializer)
	@specialized(where Value == Int64, D == JSONParserDeserializer)
	@specialized(where Value == Int128, D == JSONParserDeserializer)
	@specialized(where Value == UInt, D == JSONParserDeserializer)
	@specialized(where Value == UInt8, D == JSONParserDeserializer)
	@specialized(where Value == UInt16, D == JSONParserDeserializer)
	@specialized(where Value == UInt32, D == JSONParserDeserializer)
	@specialized(where Value == UInt64, D == JSONParserDeserializer)
	@specialized(where Value == UInt128, D == JSONParserDeserializer)
	package static func decodeValue<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Value {
		try decoder.deserializeAny(IntegerVisitor<Value>())
	}

	/// Go's numeric object keys use decimal string conversion, which permits
	/// leading zeroes, and a sign only for signed destinations. Swift's checked
	/// conversion rejects overflow; object keys have separate spelling rules.
	package static func decodeKey(_ text: String) throws(DeserializationError) -> Value {
		if !Value.isSigned, let first = text.utf8.first, first == 43 || first == 45 {
			throw .dataCorrupted()
		}
		guard let value = Value(text, radix: 10) else { throw .dataCorrupted() }
		return value
	}

	package func serialize(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
	) throws(SerializationError) {
		try value.serialize(to: encoder)
	}
}

private struct IntegerVisitor<Value: FixedWidthInteger & JSONDeserializable>: JSONDeserializationVisitor {
	typealias DeserializedValue = Value
	var prefersArbitraryPrecisionNumbers: Bool { true }

	@specialized(where Value == Int)
	@specialized(where Value == Int8)
	@specialized(where Value == Int16)
	@specialized(where Value == Int32)
	@specialized(where Value == Int64)
	@specialized(where Value == Int128)
	@specialized(where Value == UInt)
	@specialized(where Value == UInt8)
	@specialized(where Value == UInt16)
	@specialized(where Value == UInt32)
	@specialized(where Value == UInt64)
	@specialized(where Value == UInt128)
	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(DeserializationError) -> Value {
		let bytes = text.span
		guard bytes.count > 0 else { throw .dataCorrupted() }
		// 45: '-'; 48...57: digits, where a leading '0' must stand alone.
		let negative = bytes[0] == 45
		guard !negative || Value.isSigned else { throw .dataCorrupted() }
		let start = negative ? 1 : 0
		guard start < bytes.count else { throw .dataCorrupted() }
		guard bytes[start] != 48 || bytes.count == start + 1 else {
			throw .dataCorrupted()
		}
		for index in start..<bytes.count {
			let byte = bytes[index]
			guard byte >= 48, byte <= 57 else { throw .dataCorrupted() }
		}
		return try JSONDeserializer().deserialize(Value.self, from: text)
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(DeserializationError) -> Value {
		try visitArbitraryPrecisionNumber(ContiguousUTF8(text).utf8Span)
	}

	func visit(_ value: Bool) throws(DeserializationError) -> Value {
		throw .dataCorrupted()
	}

	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) -> Value {
		throw .dataCorrupted()
	}

	func visit(
		deserializer: inout some JSONDictionaryDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) -> Value {
		throw .dataCorrupted()
	}

	func visit(
		deserializer: inout some JSONArrayDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) -> Value {
		throw .dataCorrupted()
	}

	func visitNone() throws(DeserializationError) -> Value {
		throw .dataCorrupted()
	}
}
