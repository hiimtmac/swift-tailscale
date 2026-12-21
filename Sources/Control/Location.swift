// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct Location: ControlRecord, Equatable, Sendable {
	package var country: String = ""
	package var countryCode: String = ""
	package var city: String = ""
	package var cityCode: String = ""
	package var latitude: Double = 0
	package var longitude: Double = 0
	package var priority: Int64 = 0

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case country = "country"
		case countryCode = "countrycode"
		case city = "city"
		case cityCode = "citycode"
		case latitude = "latitude"
		case longitude = "longitude"
		case priority = "priority"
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
		case .country:
			try country.decodeField(default: "", from: decoder, context: &context)
		case .countryCode:
			try countryCode.decodeField(default: "", from: decoder, context: &context)
		case .city:
			try city.decodeField(default: "", from: decoder, context: &context)
		case .cityCode:
			try cityCode.decodeField(default: "", from: decoder, context: &context)
		case .latitude:
			try latitude.decodeField(default: 0, from: decoder, context: &context)
		case .longitude:
			try longitude.decodeField(default: 0, from: decoder, context: &context)
		case .priority:
			try priority.decodeField(default: 0, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		if !country.isEmpty { try c.field("Country", country, ordinal: &ordinal, context: &context) }
		if !countryCode.isEmpty {
			try c.field("CountryCode", countryCode, ordinal: &ordinal, context: &context)
		}
		if !city.isEmpty { try c.field("City", city, ordinal: &ordinal, context: &context) }
		if !cityCode.isEmpty { try c.field("CityCode", cityCode, ordinal: &ordinal, context: &context) }
		try c.field("Latitude", latitude, ordinal: &ordinal, context: &context)
		try c.field("Longitude", longitude, ordinal: &ordinal, context: &context)
		try c.field("Priority", priority, ordinal: &ordinal, context: &context)
	}
}
