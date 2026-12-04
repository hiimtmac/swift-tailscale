// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NewCodable

// Preserve Go integer spelling and key rules. The exactly pinned New Codable
// parser owns checked numeric conversion since the provider's overflow repair.
package struct CheckedJSONInteger<Value: FixedWidthInteger & JSONCodable & Sendable>:
	JSONDecodable, JSONEncodable, Equatable, Sendable
{
	package let value: Value

	package init(_ value: Value) {
		self.value = value
	}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> Self {
		try Self(decodeValue(from: &decoder))
	}

	// Keep integer decoding specialized across the package module boundary: the
	// generic path was measured substantially slower (`GoJSONPolicy.md`, Integers).
	@specialized(where Value == Int, D == JSONParserDecoder)
	@specialized(where Value == Int8, D == JSONParserDecoder)
	@specialized(where Value == Int16, D == JSONParserDecoder)
	@specialized(where Value == Int32, D == JSONParserDecoder)
	@specialized(where Value == Int64, D == JSONParserDecoder)
	@specialized(where Value == Int128, D == JSONParserDecoder)
	@specialized(where Value == UInt, D == JSONParserDecoder)
	@specialized(where Value == UInt8, D == JSONParserDecoder)
	@specialized(where Value == UInt16, D == JSONParserDecoder)
	@specialized(where Value == UInt32, D == JSONParserDecoder)
	@specialized(where Value == UInt64, D == JSONParserDecoder)
	@specialized(where Value == UInt128, D == JSONParserDecoder)
	package static func decodeValue<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> Value {
		try decoder.decodeAny(IntegerVisitor<Value>())
	}

	/// Go's numeric object keys use decimal string conversion, which permits
	/// leading zeroes, and a sign only for signed destinations. Swift's checked
	/// conversion rejects overflow; object keys have separate spelling rules.
	package static func decodeKey(_ text: String) throws(CodingError.Decoding) -> Value {
		if !Value.isSigned, let first = text.utf8.first, first == 43 || first == 45 {
			throw .init(kind: .dataCorrupted)
		}
		guard let value = Value(text, radix: 10) else { throw .init(kind: .dataCorrupted) }
		return value
	}

	package func encode(to encoder: inout JSONDirectEncoder) throws(CodingError.Encoding) {
		try value.encode(to: &encoder)
	}
}

private struct IntegerVisitor<Value: FixedWidthInteger & JSONDecodable>: JSONDecodingVisitor {
	typealias DecodedValue = Value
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
	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(CodingError.Decoding) -> Value {
		let bytes = text.span
		guard bytes.count > 0 else { throw .init(kind: .dataCorrupted) }
		// 45: '-'; 48...57: digits, where a leading '0' must stand alone.
		let negative = bytes[0] == 45
		guard !negative || Value.isSigned else { throw .init(kind: .dataCorrupted) }
		let start = negative ? 1 : 0
		guard start < bytes.count else { throw .init(kind: .dataCorrupted) }
		guard bytes[start] != 48 || bytes.count == start + 1 else {
			throw .init(kind: .dataCorrupted)
		}
		for index in start..<bytes.count {
			let byte = bytes[index]
			guard byte >= 48, byte <= 57 else { throw .init(kind: .dataCorrupted) }
		}
		return try NewJSONDecoder().decode(Value.self, from: text)
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(CodingError.Decoding) -> Value {
		try visitArbitraryPrecisionNumber(text.utf8Span)
	}

	func visit(_ value: Bool) throws(CodingError.Decoding) -> Value {
		throw .init(kind: .dataCorrupted)
	}

	func visitUTF8Bytes(_ text: UTF8Span) throws(CodingError.Decoding) -> Value {
		throw .init(kind: .dataCorrupted)
	}

	func visit(decoder: inout some JSONDictionaryDecoder & ~Escapable) throws(CodingError.Decoding) -> Value {
		throw .init(kind: .dataCorrupted)
	}

	func visit(decoder: inout some JSONArrayDecoder & ~Escapable) throws(CodingError.Decoding) -> Value {
		throw .init(kind: .dataCorrupted)
	}

	func visitNone() throws(CodingError.Decoding) -> Value {
		throw .init(kind: .dataCorrupted)
	}
}
