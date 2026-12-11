// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct TKAInfo: ControlRecord, Sendable {
	package var head: String = ""
	package var disabled: Bool = false

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case head = "head"
		case disabled = "disabled"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}

	package static var decodingDefault: Self {
		Self()
	}

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .head:
			try head.decodeField(default: "", from: decoder, context: &context)
		case .disabled:
			try disabled.decodeField(default: false, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("Head", head, ordinal: &ordinal, context: &context)
		try c.field("Disabled", disabled, ordinal: &ordinal, context: &context)
	}
}
