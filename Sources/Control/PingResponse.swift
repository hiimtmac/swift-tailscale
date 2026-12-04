// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

// The pinned Rust response remains a serde unit struct, encoded as null.
package struct PingResponse: ControlValue, Sendable {
	package init() {}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		guard try decoder.decodeNil() else { throw .init(kind: .dataCorrupted) }
		return Self()
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeNil()
	}
}
