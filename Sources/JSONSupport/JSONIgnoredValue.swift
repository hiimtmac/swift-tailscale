// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

/// Consume unknown fields through the normal parser, retaining syntax checks
/// without a JSON value tree. Upstream's automatic skip path doesn't validate
/// the full number grammar, so explicitly visit arbitrary-precision tokens.
package struct JSONIgnoredValue: JSONDecodable {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeAny(IgnoredValueVisitor())
		return Self()
	}
}

private struct IgnoredValueVisitor: JSONDecodingVisitor {
	typealias DecodedValue = Void
	var prefersArbitraryPrecisionNumbers: Bool { true }

	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(CodingError.Decoding) {
		try JSONNumberSyntax.validate(text)
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(CodingError.Decoding) {
		try JSONNumberSyntax.validate(text.utf8Span)
	}

	func visit(_ value: Bool) throws(CodingError.Decoding) {}

	func visitUTF8Bytes(_ text: UTF8Span) throws(CodingError.Decoding) {}

	func visitNone() throws(CodingError.Decoding) {}

	func visit(decoder: inout some JSONDictionaryDecoder & ~Escapable) throws(CodingError.Decoding) {
		try decoder.decodeEachField { _ throws(CodingError.Decoding) in
		} andValue: { value throws(CodingError.Decoding) in
			_ = try value.decode(JSONIgnoredValue.self)
		}
	}

	func visit(decoder: inout some JSONArrayDecoder & ~Escapable) throws(CodingError.Decoding) {
		try decoder.decodeEachElement { value throws(CodingError.Decoding) in
			_ = try value.decode(JSONIgnoredValue.self)
		}
	}
}
