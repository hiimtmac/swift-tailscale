// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.
package import Keys
package import Serialization
package import SerializationJSON

package struct PeerChange: ControlRecord, Sendable {
	package var nodeId: Int64 = 0
	package var derpRegion: Int = 0
	package var cap: CapabilityVersion = .init(rawValue: 0)
	package var capMap: CapabilityMap? = nil
	package var endpoints: [SocketAddressText]? = nil
	package var key: NodePublicKey? = nil
	package var keySignature: JSONBytes? = nil
	package var discoKey: DiscoPublicKey? = nil
	package var online: Bool? = nil
	package var lastSeen: ControlTimestamp? = nil
	package var keyExpiry: ControlTimestamp? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case nodeId = "nodeid"
		case derpRegion = "derpregion"
		case cap = "cap"
		case capMap = "capmap"
		case endpoints = "endpoints"
		case key = "key"
		case keySignature = "keysignature"
		case discoKey = "discokey"
		case online = "online"
		case lastSeen = "lastseen"
		case keyExpiry = "keyexpiry"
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
		case .nodeId:
			try nodeId.decodeField(default: 0, from: decoder, context: &context)
		case .derpRegion:
			try derpRegion.decodeField(default: 0, from: decoder, context: &context)
		case .cap:
			try cap.decodeField(default: CapabilityVersion(rawValue: 0), from: decoder, context: &context)
		case .capMap:
			try capMap.merge(from: decoder, context: &context)
		case .endpoints:
			try endpoints.merge(from: decoder, context: &context)
		case .key:
			try key.merge(from: decoder, context: &context)
		case .keySignature:
			try keySignature.merge(from: decoder, context: &context)
		case .discoKey:
			try discoKey.merge(from: decoder, context: &context)
		case .online:
			try online.merge(from: decoder, context: &context)
		case .lastSeen:
			try lastSeen.merge(from: decoder, context: &context)
		case .keyExpiry:
			try keyExpiry.merge(from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("NodeID", nodeId, ordinal: &ordinal, context: &context)
		try c.field("DERPRegion", derpRegion, ordinal: &ordinal, context: &context)
		try c.field("Cap", cap, ordinal: &ordinal, context: &context)
		try c.optional("CapMap", capMap, ordinal: &ordinal, context: &context)
		try c.optional("Endpoints", endpoints, ordinal: &ordinal, context: &context)
		try c.optional("Key", key, ordinal: &ordinal, context: &context)
		try c.optional("KeySignature", keySignature, ordinal: &ordinal, context: &context)
		try c.optional("DiscoKey", discoKey, ordinal: &ordinal, context: &context)
		try c.optional("Online", online, ordinal: &ordinal, context: &context)
		try c.optional("LastSeen", lastSeen, ordinal: &ordinal, context: &context)
		try c.optional("KeyExpiry", keyExpiry, ordinal: &ordinal, context: &context)
	}
}
