// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import NewCodable

// The wire conformance stays in Control; Keys keeps its existing dependencies.
extension PublicKey: ControlScalar {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		if try decoder.decodeNil() { return Self(bytes: InlineArray(repeating: 0)) }
		return try decoder.decodeString(ControlPublicKeyVisitor<Purpose>())
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(description)
	}
}

private struct ControlPublicKeyVisitor<Purpose: KeyPurpose>: DecodingStringVisitor {
	typealias DecodedValue = PublicKey<Purpose>

	/// An empty string is rejected, as Go's `parseHex` and Rust's key parser do.
	func visitUTF8Bytes(_ text: UTF8Span) throws(CodingError.Decoding) -> DecodedValue {
		do { return try PublicKey(text: text) } catch {
			throw .init(kind: .dataCorrupted)
		}
	}
}
