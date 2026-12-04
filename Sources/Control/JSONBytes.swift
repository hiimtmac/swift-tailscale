// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
public import NewCodable
import PlatformFoundation

/// Go's []byte accepts base64 text or an array of byte integers. Data remains
/// confined to the existing base64 boundary; JSON parsing uses the guarded visitor.
package struct JSONBytes: ControlValue, Sendable, Equatable {
	package var bytes: [UInt8]

	package init(_ bytes: [UInt8] = []) {
		self.bytes = bytes
	}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decoder.decodeAny(BytesVisitor())
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(Data(bytes).base64EncodedString())
	}
}

private struct BytesVisitor: JSONDecodingVisitor {
	typealias DecodedValue = JSONBytes
	var prefersArbitraryPrecisionNumbers: Bool { true }

	func visitUTF8Bytes(_ bytes: UTF8Span) throws(CodingError.Decoding) -> JSONBytes {
		let text = String(copying: bytes).replacing("\r", with: "").replacing("\n", with: "")
		guard let data = Data(base64Encoded: text) else { throw .init(kind: .dataCorrupted) }
		return JSONBytes(Array(data))
	}

	func visitNone() throws(CodingError.Decoding) -> JSONBytes {
		JSONBytes()
	}

	func visit(decoder: inout some JSONArrayDecoder & ~Escapable) throws(CodingError.Decoding) -> JSONBytes {
		var bytes: [UInt8] = []
		try decoder.decodeEachElement { value throws(CodingError.Decoding) in
			if try value.decodeNil() {
				bytes.append(0)
			} else {
				try bytes.append(CheckedJSONInteger<UInt8>.decodeValue(from: &value))
			}
		}
		return JSONBytes(bytes)
	}

	func visitArbitraryPrecisionNumber(_ text: UTF8Span) throws(CodingError.Decoding) -> JSONBytes {
		throw .init(kind: .dataCorrupted)
	}

	func visitArbitraryPrecisionNumber(_ text: String) throws(CodingError.Decoding) -> JSONBytes {
		throw .init(kind: .dataCorrupted)
	}

	func visit(_ value: Bool) throws(CodingError.Decoding) -> JSONBytes {
		throw .init(kind: .dataCorrupted)
	}

	func visit(decoder: inout some JSONDictionaryDecoder & ~Escapable) throws(CodingError.Decoding) -> JSONBytes {
		throw .init(kind: .dataCorrupted)
	}
}
