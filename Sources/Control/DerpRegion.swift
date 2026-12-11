// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct DerpRegion: ControlRecord, Sendable, Equatable {
	package var id: Int = 0
	package var code: String = ""
	package var name: String = ""
	package var latitude: Double = 0
	package var longitude: Double = 0
	package var avoid: Bool = false
	package var noMeasureNoHome: Bool = false
	package var nodes: [DerpServer] = []

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case id = "regionid"
		case code = "regioncode"
		case name = "regionname"
		case latitude = "latitude"
		case longitude = "longitude"
		case avoid = "avoid"
		case noMeasureNoHome = "nomeasurenohome"
		case nodes = "nodes"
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
		case .id:
			try id.decodeField(default: 0, from: decoder, context: &context)
		case .code:
			try code.decodeField(default: "", from: decoder, context: &context)
		case .name:
			try name.decodeField(default: "", from: decoder, context: &context)
		case .latitude:
			try latitude.decodeField(default: 0, from: decoder, context: &context)
		case .longitude:
			try longitude.decodeField(default: 0, from: decoder, context: &context)
		case .avoid:
			try avoid.decodeField(default: false, from: decoder, context: &context)
		case .noMeasureNoHome:
			try noMeasureNoHome.decodeField(default: false, from: decoder, context: &context)
		case .nodes:
			try nodes.decodeField(default: [], from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("RegionID", id, ordinal: &ordinal, context: &context)
		try c.field("RegionCode", code, ordinal: &ordinal, context: &context)
		try c.field("RegionName", name, ordinal: &ordinal, context: &context)
		try c.field("Latitude", latitude, ordinal: &ordinal, context: &context)
		try c.field("Longitude", longitude, ordinal: &ordinal, context: &context)
		try c.field("Avoid", avoid, ordinal: &ordinal, context: &context)
		try c.field("NoMeasureNoHome", noMeasureNoHome, ordinal: &ordinal, context: &context)
		try c.field("Nodes", nodes, ordinal: &ordinal, context: &context)
	}
}
