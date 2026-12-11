// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
public import SerializationJSON
import PlatformFoundation

/// Go's []byte accepts base64 text or an array of byte integers. Data remains
/// confined to the existing base64 boundary; JSON parsing uses the guarded visitor.
package struct JSONBytes: ControlValue, Sendable, Equatable {
	package var bytes: [UInt8]

	package init(_ bytes: [UInt8] = []) {
		self.bytes = bytes
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeAny(BytesVisitor())
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(Data(bytes).base64EncodedString())
	}
}

private struct BytesVisitor: JSONDeserializationVisitor {
	typealias DeserializedValue = JSONBytes
	var prefersArbitraryPrecisionNumbers: Bool { true }

	func visitUTF8Bytes(_ bytes: UTF8Span) throws(DeserializationError) -> JSONBytes {
		let text = String(copying: bytes).replacing("\r", with: "").replacing("\n", with: "")
		guard let data = Data(base64Encoded: text) else { throw .dataCorrupted() }
		return JSONBytes(Array(data))
	}

	func visitNone() throws(DeserializationError) -> JSONBytes {
		JSONBytes()
	}

	func visit(
		deserializer: inout some JSONArrayDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) -> JSONBytes {
		var bytes: [UInt8] = []
		while var element = try deserializer.nextElement() {
			if try element.deserializeNil() {
				bytes.append(0)
			} else {
				try bytes.append(CheckedJSONInteger<UInt8>.decodeValue(from: element))
			}
		}
		return JSONBytes(bytes)
	}

	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(DeserializationError) -> JSONBytes {
		throw .dataCorrupted()
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(DeserializationError) -> JSONBytes {
		throw .dataCorrupted()
	}

	func visit(_ value: Bool) throws(DeserializationError) -> JSONBytes {
		throw .dataCorrupted()
	}

	func visit(
		deserializer: inout some JSONDictionaryDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) -> JSONBytes {
		throw .dataCorrupted()
	}
}
