// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON
package import PacketFilter

package struct DstPort: ControlRecord, Sendable, Equatable {
	package var ip: IPRange = .wildcard
	package var ports = PortRange(first: 0, last: 0)

	package init(
		ip: IPRange,
		ports: PortRange
	) {
		self.ip = ip
		self.ports = ports
	}

	package enum Field: String, CaseIterable, ControlRecordField {
		case ip = "ip"
		case ports = "ports"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var decodingDefault: Self { Self(ip: .wildcard, ports: .init(first: 0, last: 0)) }

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .ip: try ip.decodeField(default: .wildcard, from: decoder, context: &context)
		case .ports:
			try ports.decodeField(default: .init(first: 0, last: 0), from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("IP", ip, ordinal: &ordinal, context: &context)
		try c.field("Ports", ports, ordinal: &ordinal, context: &context)
	}
}

extension PortRange: ControlRecord {
	package enum Field: String, CaseIterable, ControlRecordField {
		case first = "first"
		case last = "last"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var decodingDefault: Self { Self(first: 0, last: 0) }

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .first: try first.decodeField(default: 0, from: decoder, context: &context)
		case .last: try last.decodeField(default: 0, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("First", first, ordinal: &ordinal, context: &context)
		try c.field("Last", last, ordinal: &ordinal, context: &context)
	}
}

extension IpProto: ControlValue {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return Self(0) }
		return try Self(CheckedJSONInteger<Int64>.decodeValue(from: decoder))
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(rawValue)
	}
}
