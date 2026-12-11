// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct MapResponse: ControlRecord, Sendable {
	package var mapSessionHandle: String = ""
	package var seq: Int64 = 0
	package var keepAlive: Bool = false
	package var pingRequest: PingRequest? = nil
	package var popBrowserUrl: String = ""
	package var node: Node? = nil
	package var derpMap: DerpMap? = nil
	package var peers: [Node]? = nil
	package var peersChanged: [Node]? = nil
	package var peersRemoved: [Int64]? = nil
	package var peersChangedPatch: [PeerChange]? = nil
	package var peerSeenChange: NodeIDMap<Bool> = .init()
	package var onlineChange: NodeIDMap<Bool> = .init()
	package var dnsConfig: DNSConfig? = nil
	package var domain: String = ""
	package var collectServices: Bool? = nil
	package var packetFilter: [FilterRule]? = nil
	package var packetFilters: [String: [FilterRule]?] = [:]
	package var userProfiles: [UserProfile] = []
	package var controlTime: ControlTimestamp? = nil
	package var tkaInfo: TKAInfo? = nil
	package var domainDataPlaneAuditLogId: String = ""
	package var debug: ControlDebug? = nil
	package var controlDialPlan: ControlDialPlan? = nil
	package var clientVersion: ClientVersion? = nil
	package var defaultAutoUpdate: Bool? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case mapSessionHandle = "mapsessionhandle"
		case seq = "seq"
		case keepAlive = "keepalive"
		case pingRequest = "pingrequest"
		case popBrowserUrl = "popbrowserurl"
		case node = "node"
		case derpMap = "derpmap"
		case peers = "peers"
		case peersChanged = "peerschanged"
		case peersRemoved = "peersremoved"
		case peersChangedPatch = "peerschangedpatch"
		case peerSeenChange = "peerseenchange"
		case onlineChange = "onlinechange"
		case dnsConfig = "dnsconfig"
		case domain = "domain"
		case collectServices = "collectservices"
		case packetFilter = "packetfilter"
		case packetFilters = "packetfilters"
		case userProfiles = "userprofiles"
		case controlTime = "controltime"
		case tkaInfo = "tkainfo"
		case domainDataPlaneAuditLogId = "domaindataplaneauditlogid"
		case debug = "debug"
		case controlDialPlan = "controldialplan"
		case clientVersion = "clientversion"
		case defaultAutoUpdate = "defaultautoupdate"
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
		case .mapSessionHandle:
			try mapSessionHandle.decodeField(default: "", from: decoder, context: &context)
		case .seq:
			try seq.decodeField(default: 0, from: decoder, context: &context)
		case .keepAlive:
			try keepAlive.decodeField(default: false, from: decoder, context: &context)
		case .pingRequest:
			try pingRequest.merge(from: decoder, context: &context)
		case .popBrowserUrl:
			try popBrowserUrl.decodeField(default: "", from: decoder, context: &context)
		case .node:
			try node.merge(from: decoder, context: &context)
		case .derpMap:
			try derpMap.merge(from: decoder, context: &context)
		case .peers:
			try peers.merge(from: decoder, context: &context)
		case .peersChanged:
			try peersChanged.merge(from: decoder, context: &context)
		case .peersRemoved:
			if try decoder.deserializeNil() {
				peersRemoved = nil
			} else {
				peersRemoved = try [ControlInteger<Int64>].decode(from: decoder, context: &context).map(
					\.value
				)
			}
		case .peersChangedPatch:
			try peersChangedPatch.merge(from: decoder, context: &context)
		case .peerSeenChange:
			try peerSeenChange.decodeField(default: NodeIDMap<Bool>(), from: decoder, context: &context)
		case .onlineChange:
			try onlineChange.decodeField(default: NodeIDMap<Bool>(), from: decoder, context: &context)
		case .dnsConfig:
			try dnsConfig.merge(from: decoder, context: &context)
		case .domain:
			try domain.decodeField(default: "", from: decoder, context: &context)
		case .collectServices:
			try collectServices.merge(from: decoder, context: &context)
		case .packetFilter:
			try packetFilter.merge(from: decoder, context: &context)
		case .packetFilters:
			try packetFilters.decodeField(default: [:], from: decoder, context: &context)
		case .userProfiles:
			try userProfiles.decodeField(default: [], from: decoder, context: &context)
		case .controlTime:
			try controlTime.merge(from: decoder, context: &context)
		case .tkaInfo:
			try tkaInfo.merge(from: decoder, context: &context)
		case .domainDataPlaneAuditLogId:
			try domainDataPlaneAuditLogId.decodeField(default: "", from: decoder, context: &context)
		case .debug:
			try debug.merge(from: decoder, context: &context)
		case .controlDialPlan:
			try controlDialPlan.merge(from: decoder, context: &context)
		case .clientVersion:
			try clientVersion.merge(from: decoder, context: &context)
		case .defaultAutoUpdate:
			try defaultAutoUpdate.merge(from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("MapSessionHandle", mapSessionHandle, ordinal: &ordinal, context: &context)
		try c.field("Seq", seq, ordinal: &ordinal, context: &context)
		try c.field("KeepAlive", keepAlive, ordinal: &ordinal, context: &context)
		try c.optional("PingRequest", pingRequest, ordinal: &ordinal, context: &context)
		try c.optional("PopBrowserUrl", popBrowserUrl, ordinal: &ordinal, context: &context)
		try c.optional("Node", node, ordinal: &ordinal, context: &context)
		try c.optional("DERPMap", derpMap, ordinal: &ordinal, context: &context)
		try c.optional("Peers", peers, ordinal: &ordinal, context: &context)
		try c.optional("PeersChanged", peersChanged, ordinal: &ordinal, context: &context)
		try c.optional("PeersRemoved", peersRemoved, ordinal: &ordinal, context: &context)
		try c.optional("PeersChangedPatch", peersChangedPatch, ordinal: &ordinal, context: &context)
		try c.field("PeerSeenChange", peerSeenChange, ordinal: &ordinal, context: &context)
		try c.field("OnlineChange", onlineChange, ordinal: &ordinal, context: &context)
		try c.optional("DNSConfig", dnsConfig, ordinal: &ordinal, context: &context)
		try c.field("Domain", domain, ordinal: &ordinal, context: &context)
		try c.optional("CollectServices", collectServices, ordinal: &ordinal, context: &context)
		try c.optional("PacketFilter", packetFilter, ordinal: &ordinal, context: &context)
		try c.field("PacketFilters", packetFilters, ordinal: &ordinal, context: &context)
		try c.field("UserProfiles", userProfiles, ordinal: &ordinal, context: &context)
		try c.optional("ControlTime", controlTime, ordinal: &ordinal, context: &context)
		try c.optional("TKAInfo", tkaInfo, ordinal: &ordinal, context: &context)
		try c.field(
			"DomainDataPlaneAuditLogID",
			domainDataPlaneAuditLogId,
			ordinal: &ordinal,
			context: &context
		)
		try c.optional("Debug", debug, ordinal: &ordinal, context: &context)
		try c.optional("ControlDialPlan", controlDialPlan, ordinal: &ordinal, context: &context)
		try c.optional("ClientVersion", clientVersion, ordinal: &ordinal, context: &context)
		try c.optional("DefaultAutoUpdate", defaultAutoUpdate, ordinal: &ordinal, context: &context)
	}
}
