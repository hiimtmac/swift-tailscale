// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct Service: ControlRecord, Equatable, Sendable {
	package var proto: ServiceProtocol = .init("")
	package var port: UInt16 = 0
	package var description: String = ""

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case proto = "proto"
		case port = "port"
		case description = "description"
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
		case .proto:
			try proto.decodeField(default: ServiceProtocol(""), from: decoder, context: &context)
		case .port:
			try port.decodeField(default: 0, from: decoder, context: &context)
		case .description:
			try description.decodeField(default: "", from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("Proto", proto, ordinal: &ordinal, context: &context)
		try c.field("Port", port, ordinal: &ordinal, context: &context)
		try c.field("Description", description, ordinal: &ordinal, context: &context)
	}
}
