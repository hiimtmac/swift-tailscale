// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Go carries network grants and application grants in the same wire record.
/// An application-only grant does not produce a network permission.
import JSONSupport
package import Serialization
package import SerializationJSON
package import PacketFilter

package struct FilterRule: ControlRecord, Sendable, Equatable {
	package static let defaultProtocols: [IpProto] = [.icmp, .icmpv6, .tcp, .udp]
	package var srcIPs: [SrcIP] = []
	package var ipProto: [IpProto] = Self.defaultProtocols
	package var dstPorts: [DstPort]? = nil
	package var capGrant: [CapGrant]? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case srcIPs = "srcips"
		case ipProto = "ipproto"
		case dstPorts = "dstports"
		case capGrant = "capgrant"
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
		case .srcIPs:
			try srcIPs.decodeField(default: [], from: decoder, context: &context)
		case .ipProto:
			try ipProto.decodeField(default: Self.defaultProtocols, from: decoder, context: &context)
			if ipProto.isEmpty { ipProto = Self.defaultProtocols }
		case .dstPorts:
			try dstPorts.merge(from: decoder, context: &context)
		case .capGrant:
			try capGrant.merge(from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("SrcIPs", srcIPs, ordinal: &ordinal, context: &context)
		if ipProto != Self.defaultProtocols, !ipProto.isEmpty {
			try c.field("IPProto", ipProto, ordinal: &ordinal, context: &context)
		}
		try c.optional("DstPorts", dstPorts, ordinal: &ordinal, context: &context)
		try c.optional("CapGrant", capGrant, ordinal: &ordinal, context: &context)
	}

	package var networkRule: Rule? {
		guard let dstPorts else { return nil }
		var src = SrcMatch()
		for source in srcIPs {
			switch source {
			case .ipRange(let range): src.pfxs.append(contentsOf: range.prefixes.map(\.prefix))
			case .nodeCap(let cap): src.caps.append(cap)
			}
		}
		let dst = dstPorts.map { DstMatch(ports: $0.ports, ips: $0.ip.prefixes.map(\.prefix)) }
		return Rule(src: src, protos: ipProto, dst: dst)
	}
}
