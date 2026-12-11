// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

/// Preserve unknown ping vocabulary so a newer request does not discard a map update.
package struct PingType: ControlScalar, Sendable, Equatable {
	package let rawValue: String

	package init(rawValue: String) {
		self.rawValue = rawValue
	}

	package static let c2n = Self(rawValue: "c2n")
	package static let disco = Self(rawValue: "disco")
	package static let tsmp = Self(rawValue: "TSMP")
	package static let icmp = Self(rawValue: "ICMP")
	package static let peerAPI = Self(rawValue: "peerapi")

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try Self(rawValue: decoder.deserialize(String.self))
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(rawValue)
	}
}
package struct PingRequest: ControlRecord, Sendable {
	package var url: String = ""
	package var urlIsNoise = false
	package var log = false
	package var types: [PingType] = []
	package var ip: IPAddressText? = nil
	package var payload: [UInt8]? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case url = "url"
		case urlIsNoise = "urlisnoise"
		case log = "log"
		case types = "types"
		case ip = "ip"
		case payload = "payload"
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
		case .url: try url.decodeField(default: "", from: decoder, context: &context)
		case .urlIsNoise:
			try urlIsNoise.decodeField(default: false, from: decoder, context: &context)
		case .log: try log.decodeField(default: false, from: decoder, context: &context)
		case .types:
			if try decoder.deserializeNil() { return }
			let text = try decoder.deserialize(String.self)
			types =
				text.isEmpty
				? []
				: text.split(separator: ",", omittingEmptySubsequences: false).map {
					PingType(rawValue: String($0))
				}
		case .ip:
			if try decoder.deserializeNil() { return }
			let text = try decoder.deserialize(String.self)
			do { ip = text.isEmpty ? nil : try IPAddressText(text) } catch {
				throw .dataCorrupted()
			}
		case .payload:
			if try decoder.deserializeNil() {
				payload = nil
			} else {
				let bytes = try JSONBytes.decode(from: decoder, context: &context).bytes
				payload = bytes.isEmpty ? nil : bytes
			}
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("URL", url, ordinal: &ordinal, context: &context)
		try c.field("URLIsNoise", urlIsNoise, ordinal: &ordinal, context: &context)
		try c.field("Log", log, ordinal: &ordinal, context: &context)
		try c.field(
			"Types",
			types.map(\.rawValue).joined(separator: ","),
			ordinal: &ordinal,
			context: &context
		)
		try c.field("IP", ip?.text ?? "", ordinal: &ordinal, context: &context)
		try c.optional("Payload", payload.map(JSONBytes.init), ordinal: &ordinal, context: &context)
	}
}
