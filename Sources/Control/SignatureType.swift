// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

/// Historical signature schemes use Go's TextMarshaler spellings on the wire.
package enum SignatureType: String, ControlScalar, Sendable {
	case none = "signature-none"
	case unknown = "signature-unknown"
	case v1 = "signature-v1"
	case v2 = "signature-v2"

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		let text = try decoder.decode(String.self)
		// Preserve Go UnmarshalText's fallback for unrecognized legacy names.
		return Self(rawValue: text) ?? (text.hasPrefix("signature-unknown(") ? .unknown : .none)
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encode(rawValue)
	}
}
