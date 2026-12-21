// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.
package import Keys
package import Serialization
package import SerializationJSON

package struct Node: ControlRecord, Equatable, Sendable {
	package var id: Int64 = 0
	package var stableId: String = ""
	package var name: String = ""
	package var user: Int64 = 0
	package var sharer: Int64 = 0
	package var key: NodePublicKey = .init(bytes: InlineArray(repeating: 0))
	package var keyExpiry: ControlTimestamp = .zero
	package var keySignature: JSONBytes? = nil
	package var machine: MachinePublicKey = .init(bytes: InlineArray(repeating: 0))
	package var discoKey: DiscoPublicKey = .init(bytes: InlineArray(repeating: 0))
	package var addresses: [IPPrefixText] = []
	package var allowedIps: [IPPrefixText]? = nil
	package var endpoints: [SocketAddressText] = []
	package var legacyDerpString: String = ""
	package var homeDerp: Int = 0
	package var hostInfo: HostInfo = .init()
	package var created: ControlTimestamp = .zero
	package var cap: CapabilityVersion = .init(rawValue: 0)
	package var tags: [String]? = nil
	package var primaryRoutes: [IPPrefixText] = []
	package var lastSeen: ControlTimestamp? = nil
	package var online: Bool? = nil
	package var machineAuthorized: Bool = false
	package var capabilities: [String] = []
	package var capMap: CapabilityMap = .init()
	package var unsignedPeerApiOnly: Bool = false
	package var dataPlaneAuditLogId: String = ""
	package var expired: Bool = false
	package var selfNodeV4MasqAddrForThisPeer: IPAddressText? = nil
	package var selfNodeV6MasqAddrForThisPeer: IPAddressText? = nil
	package var isWireguardOnly: Bool = false
	package var isJailed: Bool = false
	package var exitNodeDNSResolvers: [DNSResolver] = []

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case id = "id"
		case stableId = "stableid"
		case name = "name"
		case user = "user"
		case sharer = "sharer"
		case key = "key"
		case keyExpiry = "keyexpiry"
		case keySignature = "keysignature"
		case machine = "machine"
		case discoKey = "discokey"
		case addresses = "addresses"
		case allowedIps = "allowedips"
		case endpoints = "endpoints"
		case legacyDerpString = "derp"
		case homeDerp = "homederp"
		case hostInfo = "hostinfo"
		case created = "created"
		case cap = "cap"
		case tags = "tags"
		case primaryRoutes = "primaryroutes"
		case lastSeen = "lastseen"
		case online = "online"
		case machineAuthorized = "machineauthorized"
		case capabilities = "capabilities"
		case capMap = "capmap"
		case unsignedPeerApiOnly = "unsignedpeerapionly"
		case dataPlaneAuditLogId = "dataplaneauditlogid"
		case expired = "expired"
		case selfNodeV4MasqAddrForThisPeer = "selfnodev4masqaddrforthispeer"
		case selfNodeV6MasqAddrForThisPeer = "selfnodev6masqaddrforthispeer"
		case isWireguardOnly = "iswireguardonly"
		case isJailed = "isjailed"
		case exitNodeDNSResolvers = "exitnodednsresolvers"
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
		case .stableId:
			try stableId.decodeField(default: "", from: decoder, context: &context)
		case .name:
			try name.decodeField(default: "", from: decoder, context: &context)
		case .user:
			try user.decodeField(default: 0, from: decoder, context: &context)
		case .sharer:
			try sharer.decodeField(default: 0, from: decoder, context: &context)
		case .key:
			try key.decodeField(
				default: NodePublicKey(bytes: InlineArray(repeating: 0)),
				from: decoder,
				context: &context
			)
		case .keyExpiry:
			try keyExpiry.decodeField(default: .zero, from: decoder, context: &context)
		case .keySignature:
			try keySignature.merge(from: decoder, context: &context)
		case .machine:
			try machine.decodeField(
				default: MachinePublicKey(bytes: InlineArray(repeating: 0)),
				from: decoder,
				context: &context
			)
		case .discoKey:
			try discoKey.decodeField(
				default: DiscoPublicKey(bytes: InlineArray(repeating: 0)),
				from: decoder,
				context: &context
			)
		case .addresses:
			try addresses.decodeField(default: [], from: decoder, context: &context)
		case .allowedIps:
			try allowedIps.merge(from: decoder, context: &context)
		case .endpoints:
			try endpoints.decodeField(default: [], from: decoder, context: &context)
		case .legacyDerpString:
			try legacyDerpString.decodeField(default: "", from: decoder, context: &context)
		case .homeDerp:
			try homeDerp.decodeField(default: 0, from: decoder, context: &context)
		case .hostInfo:
			try hostInfo.decodeField(default: HostInfo(), from: decoder, context: &context)
		case .created:
			try created.decodeField(default: .zero, from: decoder, context: &context)
		case .cap:
			try cap.decodeField(default: CapabilityVersion(rawValue: 0), from: decoder, context: &context)
		case .tags:
			try tags.merge(from: decoder, context: &context)
		case .primaryRoutes:
			try primaryRoutes.decodeField(default: [], from: decoder, context: &context)
		case .lastSeen:
			try lastSeen.merge(from: decoder, context: &context)
		case .online:
			try online.merge(from: decoder, context: &context)
		case .machineAuthorized:
			try machineAuthorized.decodeField(default: false, from: decoder, context: &context)
		case .capabilities:
			try capabilities.decodeField(default: [], from: decoder, context: &context)
		case .capMap:
			try capMap.decodeField(default: CapabilityMap(), from: decoder, context: &context)
		case .unsignedPeerApiOnly:
			try unsignedPeerApiOnly.decodeField(default: false, from: decoder, context: &context)
		case .dataPlaneAuditLogId:
			try dataPlaneAuditLogId.decodeField(default: "", from: decoder, context: &context)
		case .expired:
			try expired.decodeField(default: false, from: decoder, context: &context)
		case .selfNodeV4MasqAddrForThisPeer:
			try selfNodeV4MasqAddrForThisPeer.merge(from: decoder, context: &context)
		case .selfNodeV6MasqAddrForThisPeer:
			try selfNodeV6MasqAddrForThisPeer.merge(from: decoder, context: &context)
		case .isWireguardOnly:
			try isWireguardOnly.decodeField(default: false, from: decoder, context: &context)
		case .isJailed:
			try isJailed.decodeField(default: false, from: decoder, context: &context)
		case .exitNodeDNSResolvers:
			try exitNodeDNSResolvers.decodeField(default: [], from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("ID", id, ordinal: &ordinal, context: &context)
		try c.field("StableID", stableId, ordinal: &ordinal, context: &context)
		try c.field("Name", name, ordinal: &ordinal, context: &context)
		try c.field("User", user, ordinal: &ordinal, context: &context)
		try c.field("Sharer", sharer, ordinal: &ordinal, context: &context)
		try c.field("Key", key, ordinal: &ordinal, context: &context)
		try c.field("KeyExpiry", keyExpiry, ordinal: &ordinal, context: &context)
		try c.optional("KeySignature", keySignature, ordinal: &ordinal, context: &context)
		try c.field("Machine", machine, ordinal: &ordinal, context: &context)
		try c.field("DiscoKey", discoKey, ordinal: &ordinal, context: &context)
		try c.field("Addresses", addresses, ordinal: &ordinal, context: &context)
		try c.optional("AllowedIPs", allowedIps, ordinal: &ordinal, context: &context)
		try c.field("Endpoints", endpoints, ordinal: &ordinal, context: &context)
		try c.field("DERP", legacyDerpString, ordinal: &ordinal, context: &context)
		try c.field("HomeDERP", homeDerp, ordinal: &ordinal, context: &context)
		try c.field("Hostinfo", hostInfo, ordinal: &ordinal, context: &context)
		try c.field("Created", created, ordinal: &ordinal, context: &context)
		try c.field("Cap", cap, ordinal: &ordinal, context: &context)
		try c.optional("Tags", tags, ordinal: &ordinal, context: &context)
		try c.field("PrimaryRoutes", primaryRoutes, ordinal: &ordinal, context: &context)
		try c.optional("LastSeen", lastSeen, ordinal: &ordinal, context: &context)
		try c.optional("Online", online, ordinal: &ordinal, context: &context)
		try c.field("MachineAuthorized", machineAuthorized, ordinal: &ordinal, context: &context)
		try c.field("Capabilities", capabilities, ordinal: &ordinal, context: &context)
		try c.field("CapMap", capMap, ordinal: &ordinal, context: &context)
		try c.field("UnsignedPeerAPIOnly", unsignedPeerApiOnly, ordinal: &ordinal, context: &context)
		try c.field("DataPlaneAuditLogID", dataPlaneAuditLogId, ordinal: &ordinal, context: &context)
		try c.field("Expired", expired, ordinal: &ordinal, context: &context)
		try c.optional(
			"SelfNodeV4MasqAddrForThisPeer",
			selfNodeV4MasqAddrForThisPeer,
			ordinal: &ordinal,
			context: &context
		)
		try c.optional(
			"SelfNodeV6MasqAddrForThisPeer",
			selfNodeV6MasqAddrForThisPeer,
			ordinal: &ordinal,
			context: &context
		)
		try c.field("IsWireGuardOnly", isWireguardOnly, ordinal: &ordinal, context: &context)
		try c.field("IsJailed", isJailed, ordinal: &ordinal, context: &context)
		try c.field("ExitNodeDNSResolvers", exitNodeDNSResolvers, ordinal: &ordinal, context: &context)
	}
}
