// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import NewCodable

package struct DerpHomeParams: ControlRecord, Sendable, Equatable {
	package var regionScore: [String: Double] = [:] { didSet { hasRegionScore = true } }
	var hasRegionScore = false

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case regionScore = "regionscore"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var decodingDefault: Self { Self() }

	package mutating func decodeField<D: JSONDecoderProtocol & ~Escapable>(
		_ field: Field,
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		switch field {
		case .regionScore:
			if try decoder.decodeNil() {
				regionScore = [:]
				hasRegionScore = false
			} else {
				try regionScore.merge(from: &decoder, context: &context)
				hasRegionScore = true
			}
		case .unknown: _ = try decoder.decode(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout JSONDirectEncoder.DictionaryEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		var ordinal = 0
		if hasRegionScore {
			try c.field("RegionScore", regionScore, ordinal: &ordinal, context: &context)
		}
	}
}
