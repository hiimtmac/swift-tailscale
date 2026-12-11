// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct DerpServer: ControlRecord, Sendable, Equatable {
	package var name: String = ""
	package var regionId: Int = 0
	package var hostname: String = ""
	package var certName: String = ""
	package var ipv4: DerpIPv4Usage = .useDNS
	package var ipv6: DerpIPv6Usage = .useDNS
	package var stunPort: StunPort = .port(3478)
	package var stunOnly: Bool = false
	package var derpPort: UInt16 = 0
	package var insecureForTests: Bool = false
	package var stunTestIp: IPAddressText? = nil
	package var canPort80: Bool = false

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case name = "name"
		case regionId = "regionid"
		case hostname = "hostname"
		case certName = "certname"
		case ipv4 = "ipv4"
		case ipv6 = "ipv6"
		case stunPort = "stunport"
		case stunOnly = "stunonly"
		case derpPort = "derpport"
		case insecureForTests = "insecurefortests"
		case stunTestIp = "stuntestip"
		case canPort80 = "canport80"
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
		case .name:
			try name.decodeField(default: "", from: decoder, context: &context)
		case .regionId:
			try regionId.decodeField(default: 0, from: decoder, context: &context)
		case .hostname:
			try hostname.decodeField(default: "", from: decoder, context: &context)
		case .certName:
			try certName.decodeField(default: "", from: decoder, context: &context)
		case .ipv4:
			try ipv4.decodeField(default: .useDNS, from: decoder, context: &context)
		case .ipv6:
			try ipv6.decodeField(default: .useDNS, from: decoder, context: &context)
		case .stunPort:
			try stunPort.decodeField(default: .port(3478), from: decoder, context: &context)
		case .stunOnly:
			try stunOnly.decodeField(default: false, from: decoder, context: &context)
		case .derpPort:
			try derpPort.decodeField(default: 0, from: decoder, context: &context)
		case .insecureForTests:
			try insecureForTests.decodeField(default: false, from: decoder, context: &context)
		case .stunTestIp:
			try stunTestIp.merge(from: decoder, context: &context)
		case .canPort80:
			try canPort80.decodeField(default: false, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("Name", name, ordinal: &ordinal, context: &context)
		try c.field("RegionID", regionId, ordinal: &ordinal, context: &context)
		try c.field("HostName", hostname, ordinal: &ordinal, context: &context)
		try c.field("CertName", certName, ordinal: &ordinal, context: &context)
		try c.field("IPv4", ipv4, ordinal: &ordinal, context: &context)
		try c.field("IPv6", ipv6, ordinal: &ordinal, context: &context)
		try c.field("STUNPort", stunPort, ordinal: &ordinal, context: &context)
		try c.field("STUNOnly", stunOnly, ordinal: &ordinal, context: &context)
		try c.field("DERPPort", derpPort, ordinal: &ordinal, context: &context)
		try c.field("InsecureForTests", insecureForTests, ordinal: &ordinal, context: &context)
		try c.optional("STUNTestIP", stunTestIp, ordinal: &ordinal, context: &context)
		try c.field("CanPort80", canPort80, ordinal: &ordinal, context: &context)
	}
}
