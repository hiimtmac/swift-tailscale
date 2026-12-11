// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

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

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return Self() }
		var grant = Self()
		var capMap = CapabilityMap()
		var caps: [String] = []
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var field = Field.unknown
			var ordinal = 0
			try object.deserializeEachField { key throws(DeserializationError) in
				field = try key.deserialize(Field.self)
			} andValue: { (value: consuming _) throws(DeserializationError) in
				try context.path.push(ordinal)
				defer { context.path.pop() }
				ordinal += 1
				switch field {
				case .dsts:
					try grant.dsts.decodeField(default: [], from: value, context: &context)
				case .capMap:
					try capMap.decodeField(default: CapabilityMap(), from: value, context: &context)
				case .caps:
					try caps.decodeField(default: [], from: value, context: &context)
				case .unknown: _ = try value.deserialize(JSONIgnoredValue.self)
				}
			}
		}
		grant.peerCaps = capMap.values
		for cap in caps { grant.peerCaps[cap] = [] }
		return grant
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serializeDictionary { object throws(SerializationError) in
			var ordinal = 0
			try object.field("Dsts", dsts, ordinal: &ordinal, context: &context)
			try object.field("CapMap", peerCaps, ordinal: &ordinal, context: &context)
		}
	}
}
