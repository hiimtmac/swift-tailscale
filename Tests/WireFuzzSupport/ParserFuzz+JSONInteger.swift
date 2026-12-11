// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Serialization
import SerializationJSON

extension ParserFuzz {
	/// Every supported width sees arbitrary scalar, array and object destinations.
	/// Keep the ordinary upstream JSONPrimitive replay as an independent path.
	package static func checkedJSONIntegers(_ input: Span<UInt8>) {
		let bytes = input.extracting(..<min(input.count, 4096))
		checkedInteger(Int.self, bytes)
		checkedInteger(Int8.self, bytes)
		checkedInteger(Int16.self, bytes)
		checkedInteger(Int32.self, bytes)
		checkedInteger(Int64.self, bytes)
		checkedInteger(Int128.self, bytes)
		checkedInteger(UInt.self, bytes)
		checkedInteger(UInt8.self, bytes)
		checkedInteger(UInt16.self, bytes)
		checkedInteger(UInt32.self, bytes)
		checkedInteger(UInt64.self, bytes)
		checkedInteger(UInt128.self, bytes)
		do {
			try GoJSONSyntax.validatePunctuation(bytes)
			_ = try JSONDeserializer().deserialize(JSONIgnoredValue.self, from: bytes.bytes)
		} catch {}
	}

	private static func checkedInteger<Value: FixedWidthInteger & JSONSerializable & JSONDeserializable & Sendable>(
		_ type: Value.Type,
		_ bytes: Span<UInt8>
	) {
		// The standard library's decimal conversion is independent of swift-serialization's
		// numeric conversion and provides an oracle for every accepted scalar.
		if let decoded = try? JSONDeserializer().deserialize(CheckedJSONInteger<Value>.self, from: bytes.bytes) {
			var start = 0
			var end = bytes.count
			while start < end, whitespace(bytes[start]) { start += 1 }
			while start < end, whitespace(bytes[end - 1]) { end -= 1 }
			let text = String(copying: try! UTF8Span(validating: bytes.extracting(start..<end)))
			precondition(Value(text, radix: 10) == decoded.value)
		}
		_ = try? JSONDeserializer().deserialize([CheckedJSONInteger<Value>?].self, from: bytes.bytes)
		_ = try? JSONDeserializer().deserialize([String: CheckedJSONInteger<Value>].self, from: bytes.bytes)
	}

	private static func whitespace(_ byte: UInt8) -> Bool {
		byte == 32 || byte == 9 || byte == 10 || byte == 13
	}
}
