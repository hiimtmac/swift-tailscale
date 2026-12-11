// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

package struct DNSConfig: ControlRecord, Sendable {
	package var resolvers: [DNSResolver?] = []
	package var routes: [String: [DNSResolver?]?] = [:]
	package var fallbackResolvers: [DNSResolver?] = []
	package var searchDomains: [String] = []
	package var magicDNS = false
	package var nameservers: [IPAddressText] = []
	package var certDomains: [String] = []
	package var extraRecords: [DNSRecord] = []
	package var exitNodeFilteredSet: [String] = []

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case resolvers = "resolvers"
		case routes = "routes"
		case fallbackResolvers = "fallbackresolvers"
		case searchDomains = "domains"
		case magicDNS = "proxied"
		case nameservers = "nameservers"
		case certDomains = "certdomains"
		case extraRecords = "extrarecords"
		case exitNodeFilteredSet = "exitnodefilteredset"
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
		case .resolvers:
			try resolvers.decodeField(default: [], from: decoder, context: &context)
		case .routes:
			try routes.decodeField(default: [:], from: decoder, context: &context)
		case .fallbackResolvers:
			try fallbackResolvers.decodeField(default: [], from: decoder, context: &context)
		case .searchDomains:
			try searchDomains.decodeField(default: [], from: decoder, context: &context)
		case .magicDNS:
			try magicDNS.decodeField(default: false, from: decoder, context: &context)
		case .nameservers:
			try nameservers.decodeField(default: [], from: decoder, context: &context)
		case .certDomains:
			try certDomains.decodeField(default: [], from: decoder, context: &context)
		case .extraRecords:
			try extraRecords.decodeField(default: [], from: decoder, context: &context)
		case .exitNodeFilteredSet:
			try exitNodeFilteredSet.decodeField(default: [], from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("Resolvers", resolvers, ordinal: &ordinal, context: &context)
		try c.field("Routes", routes, ordinal: &ordinal, context: &context)
		try c.field("FallbackResolvers", fallbackResolvers, ordinal: &ordinal, context: &context)
		try c.field("Domains", searchDomains, ordinal: &ordinal, context: &context)
		try c.field("Proxied", magicDNS, ordinal: &ordinal, context: &context)
		try c.field("Nameservers", nameservers, ordinal: &ordinal, context: &context)
		try c.field("CertDomains", certDomains, ordinal: &ordinal, context: &context)
		try c.field("ExtraRecords", extraRecords, ordinal: &ordinal, context: &context)
		try c.field("ExitNodeFilteredSet", exitNodeFilteredSet, ordinal: &ordinal, context: &context)
	}
}
