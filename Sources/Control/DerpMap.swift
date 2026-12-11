// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct DerpMap: ControlRecord, Sendable, Equatable {
	package var homeParams: DerpHomeParams? = nil
	package var regions: [Int: DerpRegion] = [:] { didSet { hasRegions = true } }
	var hasRegions = false
	package var omitDefaultRegions: Bool = false

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case homeParams = "homeparams"
		case regions = "regions"
		case omitDefaultRegions = "omitdefaultregions"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var decodingDefault: Self { Self() }

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .homeParams:
			try homeParams.merge(from: decoder, context: &context)
		case .regions:
			if try decoder.deserializeNil() {
				regions = [:]
				hasRegions = false
			} else {
				// Go deletes null region definitions, which Headscale was observed to
				// send (map.go), instead of keeping an empty region.
				var entries = regions.mapValues(Optional.some)
				try entries.merge(from: decoder, context: &context)
				regions = entries.compactMapValues(\.self)
				hasRegions = true
			}
		case .omitDefaultRegions:
			try omitDefaultRegions.decodeField(default: false, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.optional("HomeParams", homeParams, ordinal: &ordinal, context: &context)
		if hasRegions { try c.field("Regions", regions, ordinal: &ordinal, context: &context) }
		try c.field("omitDefaultRegions", omitDefaultRegions, ordinal: &ordinal, context: &context)
	}
}
