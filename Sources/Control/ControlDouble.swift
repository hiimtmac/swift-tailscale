// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
public import NewCodable

extension Double: ControlScalar {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeAny(ControlDoubleVisitor())
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(self)
	}
}

/// Go accepts finite underflow as signed zero; Foundation and the pinned upstream
/// typed converter reject it. Validate JSON's grammar before Swift's checked
/// string conversion, then reject overflow/nonfinite results. No upstream patch.
private struct ControlDoubleVisitor: JSONDecodingVisitor {
	typealias DecodedValue = Double
	var prefersArbitraryPrecisionNumbers: Bool { true }

	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(CodingError.Decoding) -> Double {
		try JSONNumberSyntax.validate(text)
		guard let value = Double(String(copying: text)), value.isFinite else {
			throw .init(kind: .dataCorrupted)
		}
		return value
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(CodingError.Decoding) -> Double {
		try visitArbitraryPrecisionNumber(text.utf8Span)
	}

	func visit(_ value: Bool) throws(CodingError.Decoding) -> Double {
		throw .init(kind: .dataCorrupted)
	}

	func visitUTF8Bytes(_ text: UTF8Span) throws(CodingError.Decoding) -> Double {
		throw .init(kind: .dataCorrupted)
	}

	func visitNone() throws(CodingError.Decoding) -> Double {
		throw .init(kind: .dataCorrupted)
	}

	func visit(decoder: inout some JSONDictionaryDecoder & ~Escapable) throws(CodingError.Decoding) -> Double {
		throw .init(kind: .dataCorrupted)
	}

	func visit(decoder: inout some JSONArrayDecoder & ~Escapable) throws(CodingError.Decoding) -> Double {
		throw .init(kind: .dataCorrupted)
	}
}
