// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct TPMInfo: ControlRecord, Equatable, Sendable {
	package var manufacturer: String = ""
	package var vendor: String = ""
	package var model: Int64 = 0
	package var firmwareVersion: UInt64 = 0
	package var specRevision: Int64 = 0

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case manufacturer = "manufacturer"
		case vendor = "vendor"
		case model = "model"
		case firmwareVersion = "firmwareversion"
		case specRevision = "specrevision"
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
		case .manufacturer:
			try manufacturer.decodeField(default: "", from: decoder, context: &context)
		case .vendor:
			try vendor.decodeField(default: "", from: decoder, context: &context)
		case .model:
			try model.decodeField(default: 0, from: decoder, context: &context)
		case .firmwareVersion:
			try firmwareVersion.decodeField(default: 0, from: decoder, context: &context)
		case .specRevision:
			try specRevision.decodeField(default: 0, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		if !manufacturer.isEmpty {
			try c.field("Manufacturer", manufacturer, ordinal: &ordinal, context: &context)
		}
		if !vendor.isEmpty { try c.field("Vendor", vendor, ordinal: &ordinal, context: &context) }
		try c.field("Model", model, ordinal: &ordinal, context: &context)
		try c.field("FirmwareVersion", firmwareVersion, ordinal: &ordinal, context: &context)
		try c.field("SpecRevision", specRevision, ordinal: &ordinal, context: &context)
	}
}
