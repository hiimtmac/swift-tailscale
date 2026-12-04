// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

/// Use with @CodableBy to retain ordinary integer properties in generated codecs.
package struct CheckedJSONIntegerStrategy<Value: FixedWidthInteger & JSONCodable & Sendable>:
	JSONCodingStrategy
{
	package init() {}

	package func decode(
		from decoder: inout some JSONDecoderProtocol & ~Escapable
	) throws(CodingError.Decoding) -> Value {
		try CheckedJSONInteger<Value>.decodeValue(from: &decoder)
	}

	package func encode(
		_ value: borrowing Value,
		to encoder: inout JSONDirectEncoder
	) throws(CodingError.Encoding) {
		try value.encode(to: &encoder)
	}
}
