// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import NewCodable
import Testing

@Suite("Checked integer integration paths")
struct JSONIntegerIntegrationTests {
	@JSONCodable
	struct Nested: Equatable {
		@CodableBy(CheckedJSONIntegerStrategy<Int32>()) var value: Int32
	}

	@JSONCodable
	struct Message: Equatable {
		var nested: JSONIntegerIntegrationTests.Nested
		var optional: CheckedJSONInteger<UInt64>?
		var array: [CheckedJSONInteger<Int8>]
		var wrapper: CheckedJSONInteger<Int128>
	}

	@Test("Strategies retain ordinary properties; wrappers cover arrays and optionals")
	func paths() throws {
		let message = Message(
			nested: Nested(value: .min),
			optional: CheckedJSONInteger(.max),
			array: [CheckedJSONInteger(.min), CheckedJSONInteger(.max)],
			wrapper: CheckedJSONInteger(.min)
		)
		let bytes: GrowableEncodingBytes = try NewJSONEncoder().encode(message)
		#expect(try NewJSONDecoder().decode(Message.self, from: bytes.bytes) == message)
		let text = #"{"nested":{"value":0},"optional":null,"array":[],"wrapper":0}"#
		#expect(try NewJSONDecoder().decode(Message.self, from: text.utf8Span).optional == nil)
	}

	@Test(
		"Overflow is rejected through each path",
		arguments: [
			#"{"nested":{"value":2147483648},"optional":null,"array":[],"wrapper":0}"#,
			#"{"nested":{"value":0},"optional":18446744073709551616,"array":[],"wrapper":0}"#,
			#"{"nested":{"value":0},"optional":null,"array":[128],"wrapper":0}"#,
			#"{"nested":{"value":0},"optional":null,"array":[],"wrapper":170141183460469231731687303715884105728}"#,
			#"{"nested":{"value":0},"optional":null,"array":[1.0],"wrapper":0}"#,
		]
	)
	func overflow(_ text: String) {
		#expect(throws: CodingError.Decoding.self) {
			try NewJSONDecoder().decode(Message.self, from: text.utf8Span)
		}
	}

	@Test("Raw bytes reject invalid UTF-8 and trailing input")
	func rawBytes() {
		for bytes: [UInt8] in [[49, 255], [49, 0], [0xef, 0xbb, 0xbf, 49], [49, 32, 50]] {
			#expect(throws: CodingError.Decoding.self) {
				try NewJSONDecoder().decode(CheckedJSONInteger<Int>.self, from: bytes.span.bytes)
			}
		}
	}
}
