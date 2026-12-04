// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

package struct NodeIDMap<Value: ControlValue & Sendable>: ControlValue, Sendable {
	package var values: [Int64: Value] = [:]

	package init() {}

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		var result = Self()
		try result.merge(from: &decoder, context: &context)
		return result
	}

	package mutating func merge<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		if try decoder.decodeNil() {
			values = [:]
			return
		}
		try values.merge(from: &decoder, context: &context)
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try values.encode(to: &encoder, context: &context)
	}
}
