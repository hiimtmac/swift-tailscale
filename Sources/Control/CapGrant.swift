// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import NewCodable

/// A grant is a root value or array element. Decode its independent legacy Caps
/// and CapMap fields before combining them, so wire field order cannot change
/// their precedence. Arrays decode fresh elements rather than merging grants.
package struct CapGrant: ControlValue, Sendable, Equatable {
	package var dsts: [IPPrefixText] = []
	package var peerCaps: [String: [RawJSON]] = [:]

	package init() {}

	private enum Field: String, CaseIterable, ControlRecordField {
		case dsts = "dsts"
		case capMap = "capmap"
		case caps = "caps"
		case unknown = ""
		static let knownFields = Self.allCases
		static let fieldIndex = ControlFieldIndex(knownFields)
	}

	package static var ignoresFieldNull: Bool { true }

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		if try decoder.decodeNil() { return Self() }
		var grant = Self()
		var capMap = CapabilityMap()
		var caps: [String] = []
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			var field = Field.unknown
			var ordinal = 0
			try object.decodeEachField { key throws(CodingError.Decoding) in
				field = try key.decode(Field.self)
			} andValue: { value throws(CodingError.Decoding) in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				switch field {
				case .dsts:
					try grant.dsts.decodeField(default: [], from: &value, context: &context)
				case .capMap:
					try capMap.decodeField(default: CapabilityMap(), from: &value, context: &context)
				case .caps:
					try caps.decodeField(default: [], from: &value, context: &context)
				case .unknown: _ = try value.decode(JSONIgnoredValue.self)
				}
			}
		}
		grant.peerCaps = capMap.values
		for cap in caps { grant.peerCaps[cap] = [] }
		return grant
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { object throws(CodingError.Encoding) in
			var ordinal = 0
			try object.field("Dsts", dsts, ordinal: &ordinal, context: &context)
			try object.field("CapMap", peerCaps, ordinal: &ordinal, context: &context)
		}
	}
}
