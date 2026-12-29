// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 `tailcfg/tka.go`. Go wire spellings/defaults take precedence; see
// `Control.docc/ControlModels.md`.

import JSONSupport
package import Keys
package import Serialization
package import SerializationJSON

/// Any of the three Tailnet Lock requests. Each sends only the fields it uses.
package struct TailnetLockRequest: ControlRecord, Sendable {
	/// Request paths; the host is unused inside the control connection.
	package enum Path {
		package static let bootstrap = "/machine/tka/bootstrap"
		package static let offer = "/machine/tka/sync/offer"
		package static let send = "/machine/tka/sync/send"
	}

	package var version: CapabilityVersion = .current
	package var nodeKey: NodePublicKey
	package var head = ""
	package var ancestors: [String]?
	package var missingUpdates: [JSONBytes]?

	package init(nodeKey: NodePublicKey) {
		self.nodeKey = nodeKey
	}

	package enum Field: String, CaseIterable, ControlRecordField {
		case version = "version"
		case nodeKey = "nodekey"
		case head = "head"
		case ancestors = "ancestors"
		case missingUpdates = "missingaums"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}

	package static var decodingDefault: Self {
		var value = Self(nodeKey: NodePublicKey(bytes: InlineArray(repeating: 0)))
		value.version = CapabilityVersion(rawValue: 0)
		return value
	}

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .version:
			try version.decodeField(default: CapabilityVersion(rawValue: 0), from: decoder, context: &context)
		case .nodeKey:
			try nodeKey.decodeField(
				default: NodePublicKey(bytes: InlineArray(repeating: 0)),
				from: decoder,
				context: &context
			)
		case .head:
			try head.decodeField(default: "", from: decoder, context: &context)
		case .ancestors:
			try ancestors.merge(from: decoder, context: &context)
		case .missingUpdates:
			try missingUpdates.merge(from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("Version", version, ordinal: &ordinal, context: &context)
		try c.field("NodeKey", nodeKey, ordinal: &ordinal, context: &context)
		try c.field("Head", head, ordinal: &ordinal, context: &context)
		try c.optional("Ancestors", ancestors, ordinal: &ordinal, context: &context)
		try c.optional("MissingAUMs", missingUpdates, ordinal: &ordinal, context: &context)
	}
}

/// Control's answer to any Tailnet Lock request; absent fields keep their defaults.
package struct TailnetLockResponse: ControlRecord, Sendable {
	package var genesis: JSONBytes?
	package var disablementSecret: JSONBytes?
	package var head = ""
	package var ancestors: [String]?
	package var missingUpdates: [JSONBytes]?

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case genesis = "genesisaum"
		case disablementSecret = "disablementsecret"
		case head = "head"
		case ancestors = "ancestors"
		case missingUpdates = "missingaums"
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
		case .genesis:
			try genesis.merge(from: decoder, context: &context)
		case .disablementSecret:
			try disablementSecret.merge(from: decoder, context: &context)
		case .head:
			try head.decodeField(default: "", from: decoder, context: &context)
		case .ancestors:
			try ancestors.merge(from: decoder, context: &context)
		case .missingUpdates:
			try missingUpdates.merge(from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.optional("GenesisAUM", genesis, ordinal: &ordinal, context: &context)
		try c.optional("DisablementSecret", disablementSecret, ordinal: &ordinal, context: &context)
		try c.field("Head", head, ordinal: &ordinal, context: &context)
		try c.optional("Ancestors", ancestors, ordinal: &ordinal, context: &context)
		try c.optional("MissingAUMs", missingUpdates, ordinal: &ordinal, context: &context)
	}
}
