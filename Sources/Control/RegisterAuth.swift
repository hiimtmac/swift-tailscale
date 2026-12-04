// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import NewCodable

package struct RegisterAuth: ControlRecord, Sendable, CustomStringConvertible,
	CustomDebugStringConvertible
{
	package var authKey: String

	package init(authKey: String) {
		self.authKey = authKey
	}

	package var description: String { "RegisterAuth([redacted])" }
	package var debugDescription: String { description }
	package enum Field: String, CaseIterable, ControlRecordField {
		case authKey = "authkey"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var decodingDefault: Self { Self(authKey: "") }

	package mutating func decodeField<D: JSONDecoderProtocol & ~Escapable>(
		_ field: Field,
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		switch field {
		case .authKey:
			try authKey.decodeField(default: "", from: &decoder, context: &context)
		case .unknown: _ = try decoder.decode(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout JSONDirectEncoder.DictionaryEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		var ordinal = 0
		try c.field("AuthKey", authKey, ordinal: &ordinal, context: &context)
	}
}
