// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

package struct CapabilityMap: ControlValue, Sendable, Equatable {
	package var values: [String: [RawJSON]]

	package init(_ values: [String: [RawJSON]] = [:]) {
		self.values = values
	}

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
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var ordinal = 0
			try object.decodeEachKeyAndValue { key, value throws(CodingError.Decoding) -> Bool in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				values[key] = try [RawJSON]?.decode(from: &value, context: &context) ?? []
				return false
			}
		}
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try values.encode(to: &encoder, context: &context)
	}
}
