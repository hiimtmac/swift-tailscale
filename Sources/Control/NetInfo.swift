// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct NetInfo: ControlRecord, Equatable, Sendable {
	package var mappingVariesByDestIp: Bool? = nil
	package var hairPinning: Bool? = nil
	package var workingIpv6: Bool? = nil
	package var osHasIpv6: Bool? = nil
	package var workingUdp: Bool? = nil
	package var workingIcmpv4: Bool? = nil
	package var havePortMap: Bool = false
	package var upnp: Bool? = nil
	package var pmp: Bool? = nil
	package var pcp: Bool? = nil
	package var preferredDerp: Int = 0
	package var linkType: String = ""
	package var derpLatency: [String: Double]? = nil
	package var firewallMode: String = ""

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case mappingVariesByDestIp = "mappingvariesbydestip"
		case hairPinning = "hairpinning"
		case workingIpv6 = "workingipv6"
		case osHasIpv6 = "oshasipv6"
		case workingUdp = "workingudp"
		case workingIcmpv4 = "workingicmpv4"
		case havePortMap = "haveportmap"
		case upnp = "upnp"
		case pmp = "pmp"
		case pcp = "pcp"
		case preferredDerp = "preferredderp"
		case linkType = "linktype"
		case derpLatency = "derplatency"
		case firewallMode = "firewallmode"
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
		case .mappingVariesByDestIp:
			try mappingVariesByDestIp.merge(from: decoder, context: &context)
		case .hairPinning:
			try hairPinning.merge(from: decoder, context: &context)
		case .workingIpv6:
			try workingIpv6.merge(from: decoder, context: &context)
		case .osHasIpv6:
			try osHasIpv6.merge(from: decoder, context: &context)
		case .workingUdp:
			try workingUdp.merge(from: decoder, context: &context)
		case .workingIcmpv4:
			try workingIcmpv4.merge(from: decoder, context: &context)
		case .havePortMap:
			try havePortMap.decodeField(default: false, from: decoder, context: &context)
		case .upnp:
			try upnp.merge(from: decoder, context: &context)
		case .pmp:
			try pmp.merge(from: decoder, context: &context)
		case .pcp:
			try pcp.merge(from: decoder, context: &context)
		case .preferredDerp:
			try preferredDerp.decodeField(default: 0, from: decoder, context: &context)
		case .linkType:
			try linkType.decodeField(default: "", from: decoder, context: &context)
		case .derpLatency:
			try derpLatency.merge(from: decoder, context: &context)
		case .firewallMode:
			try firewallMode.decodeField(default: "", from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.optional(
			"MappingVariesByDestIP",
			mappingVariesByDestIp,
			ordinal: &ordinal,
			context: &context
		)
		try c.optional("HairPinning", hairPinning, ordinal: &ordinal, context: &context)
		try c.optional("WorkingIPv6", workingIpv6, ordinal: &ordinal, context: &context)
		try c.optional("OSHasIPv6", osHasIpv6, ordinal: &ordinal, context: &context)
		try c.optional("WorkingUDP", workingUdp, ordinal: &ordinal, context: &context)
		try c.optional("WorkingICMPv4", workingIcmpv4, ordinal: &ordinal, context: &context)
		if havePortMap { try c.field("HavePortMap", havePortMap, ordinal: &ordinal, context: &context) }
		try c.optional("UPnP", upnp, ordinal: &ordinal, context: &context)
		try c.optional("PMP", pmp, ordinal: &ordinal, context: &context)
		try c.optional("PCP", pcp, ordinal: &ordinal, context: &context)
		try c.field("PreferredDERP", preferredDerp, ordinal: &ordinal, context: &context)
		try c.field("LinkType", linkType, ordinal: &ordinal, context: &context)
		try c.optional("DERPLatency", derpLatency, ordinal: &ordinal, context: &context)
		if !firewallMode.isEmpty {
			try c.field("FirewallMode", firewallMode, ordinal: &ordinal, context: &context)
		}
	}
}
