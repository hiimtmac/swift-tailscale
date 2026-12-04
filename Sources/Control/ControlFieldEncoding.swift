// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

extension JSONDirectEncoder.DictionaryEncoder {
	package mutating func field<T: ControlValue>(
		_ name: String,
		_ value: T,
		ordinal: inout Int,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try context.path.pushEncoding(ordinal)
		defer { context.path.pop() }
		ordinal += 1
		try encode(key: name) { encoder throws(CodingError.Encoding) in
			try value.encode(to: &encoder, context: &context)
		}
	}

	mutating func optional<T: ControlValue>(
		_ name: String,
		_ value: T?,
		ordinal: inout Int,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		guard let value else { return }
		try field(name, value, ordinal: &ordinal, context: &context)
	}
}
