// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import JSONSupport
package import Serialization
public import SerializationJSON

extension Double: ControlScalar {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeAny(ControlDoubleVisitor())
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(self)
	}
}

/// Go accepts finite underflow as signed zero; Foundation and the pinned upstream
/// typed converter reject it. Validate JSON's grammar before Swift's checked
/// string conversion, then reject overflow/nonfinite results. No upstream patch.
private struct ControlDoubleVisitor: JSONDeserializationVisitor {
	typealias DeserializedValue = Double
	var prefersArbitraryPrecisionNumbers: Bool { true }

	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(DeserializationError) -> Double {
		try JSONNumberSyntax.validate(text)
		guard let value = Double(String(copying: text)), value.isFinite else {
			throw .dataCorrupted()
		}
		return value
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(DeserializationError) -> Double {
		try visitArbitraryPrecisionNumber(ContiguousUTF8(text).utf8Span)
	}

	func visit(_ value: Bool) throws(DeserializationError) -> Double {
		throw .dataCorrupted()
	}

	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) -> Double {
		throw .dataCorrupted()
	}

	func visitNone() throws(DeserializationError) -> Double {
		throw .dataCorrupted()
	}

	func visit(
		deserializer: inout some JSONDictionaryDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) -> Double {
		throw .dataCorrupted()
	}

	func visit(
		deserializer: inout some JSONArrayDeserializer & ~Copyable & ~Escapable
	) throws(DeserializationError) -> Double {
		throw .dataCorrupted()
	}
}
