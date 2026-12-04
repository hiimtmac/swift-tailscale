// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import NewCodable

/// Array elements whose existing Go policy maps null to the numeric zero value.
struct ControlInteger<Value: FixedWidthInteger & JSONCodable & Sendable>: ControlValue {
	let value: Value

	init(_ value: Value) {
		self.value = value
	}

	static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try Self(decoder.decodeNil() ? 0 : CheckedJSONInteger<Value>.decodeValue(from: &decoder))
	}

	func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try value.encode(to: &encoder)
	}
}
