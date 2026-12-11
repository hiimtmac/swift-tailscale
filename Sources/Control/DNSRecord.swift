// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

package enum DNSRecord: ControlValue, Sendable, Equatable {
	case a(name: String, address: IPAddressText)
	case aaaa(name: String, address: IPAddressText)
	case other(name: String, type: String, value: String)

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		let fields = try DNSRecordFields.decode(from: decoder, context: &context)
		let type = fields.type.lowercased()
		// Go's tailcfg keeps any string and its resolver skips a value that does
		// not parse (ipn/ipnlocal/node_backend.go). A malformed or mistyped A or
		// AAAA record is therefore kept as an ignored record rather than failing
		// the whole MapResponse, which control would resend on every reconnect.
		if type.isEmpty || type == "a" || type == "aaaa", let ip = try? IPAddressText(fields.value),
			type.isEmpty || (type == "a") == ip.isIPv4
		{
			return ip.isIPv4 ? .a(name: fields.name, address: ip) : .aaaa(name: fields.name, address: ip)
		}
		return .other(name: fields.name, type: fields.type, value: fields.value)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		let fields: DNSRecordFields
		switch self {
		case .a(let name, let address): fields = .init(name: name, type: "A", value: address.text)
		case .aaaa(let name, let address): fields = .init(name: name, type: "AAAA", value: address.text)
		case .other(let name, let type, let value): fields = .init(name: name, type: type, value: value)
		}
		try fields.encode(to: encoder, context: &context)
	}
}

/// These three independent wire fields form the enum only after all duplicates
/// have been processed. DNSRecord values replace instead of merging as records.
private struct DNSRecordFields: ControlRecord {
	var name = ""
	var type = ""
	var value = ""
	enum Field: String, CaseIterable, ControlRecordField {
		case name = "name"
		case type = "type"
		case value = "value"
		case unknown = ""
		static let knownFields = Self.allCases
		static let fieldIndex = ControlFieldIndex(knownFields)
	}
	static var decodingDefault: Self { Self() }

	mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .name: try name.decodeField(default: "", from: decoder, context: &context)
		case .type: try type.decodeField(default: "", from: decoder, context: &context)
		case .value: try value.decodeField(default: "", from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("Name", name, ordinal: &ordinal, context: &context)
		try c.field("Type", type, ordinal: &ordinal, context: &context)
		try c.field("Value", value, ordinal: &ordinal, context: &context)
	}
}
