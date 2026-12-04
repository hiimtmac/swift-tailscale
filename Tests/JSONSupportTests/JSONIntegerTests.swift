// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import NewCodable
import Testing

@Suite("Checked JSON integer conversion")
struct JSONIntegerTests {
	private func check<Value: FixedWidthInteger & JSONCodable & Sendable>(
		_ type: Value.Type,
		overflow: [String]
	) throws {
		for value in [Value.min, Value.max, 0, 1] {
			let text = String(value)
			let scalar = try NewJSONDecoder().decode(CheckedJSONInteger<Value>.self, from: text.utf8Span)
			#expect(scalar.value == value)
			let nested = "[\(text),null,0]"
			let array = try NewJSONDecoder().decode(
				[CheckedJSONInteger<Value>?].self,
				from: nested.utf8Span
			)
			#expect(array == [CheckedJSONInteger(value), nil, CheckedJSONInteger(0)])
			let key = try CheckedJSONInteger<Value>.decodeKey(text)
			#expect(key == value)
			let object = "{\"\(text)\":true}"
			let keyed = try NewJSONDecoder().decode(CheckedKeys<Value>.self, from: object.utf8Span)
			#expect(keyed.values[value] == true)
			let bytes: GrowableEncodingBytes = try NewJSONEncoder().encode(scalar)
			#expect(try String(copying: UTF8Span(validating: bytes.span)) == text)
		}
		for text in overflow + [String(repeating: "9", count: 1_024)] {
			#expect(throws: CodingError.Decoding.self) {
				try NewJSONDecoder().decode(CheckedJSONInteger<Value>.self, from: text.utf8Span)
			}
			// The delimiter following an overflowing number triggered the upstream hang.
			let array = "[\(text),0]"
			#expect(throws: CodingError.Decoding.self) {
				try NewJSONDecoder().decode([CheckedJSONInteger<Value>].self, from: array.utf8Span)
			}
			#expect(throws: CodingError.Decoding.self) {
				try CheckedJSONInteger<Value>.decodeKey(text)
			}
			let object = "{\"\(text)\":true}"
			#expect(throws: CodingError.Decoding.self) {
				try NewJSONDecoder().decode(CheckedKeys<Value>.self, from: object.utf8Span)
			}
		}
	}

	@Test("Signed native and 8/16/32/64/128-bit exact limits")
	func signedLimits() throws {
		try check(Int8.self, overflow: ["128", "-129"])
		try check(Int16.self, overflow: ["32768", "-32769"])
		try check(Int32.self, overflow: ["2147483648", "-2147483649"])
		try check(Int64.self, overflow: ["9223372036854775808", "-9223372036854775809"])
		try check(
			Int.self,
			overflow: Int.bitWidth == 64
				? ["9223372036854775808", "-9223372036854775809"] : ["2147483648", "-2147483649"]
		)
		try check(
			Int128.self,
			overflow: [
				"170141183460469231731687303715884105728", "-170141183460469231731687303715884105729",
			]
		)
	}

	@Test("Unsigned native and 8/16/32/64/128-bit exact limits")
	func unsignedLimits() throws {
		try check(UInt8.self, overflow: ["256", "-1"])
		try check(UInt16.self, overflow: ["65536", "-1"])
		try check(UInt32.self, overflow: ["4294967296", "-1"])
		try check(UInt64.self, overflow: ["18446744073709551616", "-1"])
		try check(
			UInt.self,
			overflow: [UInt.bitWidth == 64 ? "18446744073709551616" : "4294967296", "-1"]
		)
		try check(UInt128.self, overflow: ["340282366920938463463374607431768211456", "-1"])
	}

	@Test(
		"Go integer lexical rules",
		arguments: [
			"1.0", "1e0", "1E+0", "1e999999", "01", "-01", "+1", "--1", "-", "\"1\"",
			"null", "true", "false", "[]", "{}", "", "1 2", "1,2", "NaN", "Infinity",
		]
	)
	func lexicalRules(_ json: String) {
		#expect(throws: CodingError.Decoding.self) {
			try NewJSONDecoder().decode(CheckedJSONInteger<Int>.self, from: json.utf8Span)
		}
	}

	@Test("Signed negative zero is accepted; unsigned negative zero is rejected")
	func negativeZero() throws {
		let decoded = try NewJSONDecoder().decode(CheckedJSONInteger<Int>.self, from: "-0".utf8Span)
		#expect(decoded.value == 0)
		#expect(throws: CodingError.Decoding.self) {
			try NewJSONDecoder().decode(CheckedJSONInteger<UInt>.self, from: "-0".utf8Span)
		}
	}

	@Test("Numeric keys retain Go decimal-string rules")
	func keySyntax() throws {
		for text in ["1", "01", "+1", "+01"] {
			#expect(try CheckedJSONInteger<Int>.decodeKey(text) == 1)
		}
		for text in ["+1", "-1", "+0", "-0"] {
			#expect(throws: CodingError.Decoding.self) { try CheckedJSONInteger<UInt>.decodeKey(text) }
		}
		#expect(try CheckedJSONInteger<UInt>.decodeKey("01") == 1)
		for text in ["1.0", "1e0", " 1", "1 ", "", "-", "--1"] {
			#expect(throws: CodingError.Decoding.self) { try CheckedJSONInteger<Int>.decodeKey(text) }
		}
	}

	@Test("Every Int8 and UInt8 value round-trips")
	func smallDomains() throws {
		for value in Int16(-128)...255 {
			let text = String(value)
			if value <= 127 {
				let decoded = try NewJSONDecoder().decode(
					CheckedJSONInteger<Int8>.self,
					from: text.utf8Span
				)
				#expect(decoded.value == Int8(value))
			}
			if value >= 0 {
				let decoded = try NewJSONDecoder().decode(
					CheckedJSONInteger<UInt8>.self,
					from: text.utf8Span
				)
				#expect(decoded.value == UInt8(value))
			}
		}
	}
}

private struct CheckedKeys<Value: FixedWidthInteger & JSONCodable & Sendable>: JSONDecodable {
	var values: [Value: Bool]

	static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var values: [Value: Bool] = [:]
			try object.decodeEachKeyAndValue { key, value throws(CodingError.Decoding) in
				let integer = try CheckedJSONInteger<Value>.decodeKey(key)
				values[integer] = try value.decode(Bool.self)
				return false
			}
			return Self(values: values)
		}
	}
}
