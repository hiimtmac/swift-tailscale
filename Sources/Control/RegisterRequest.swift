// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.
package import Keys
package import Serialization
package import SerializationJSON

package struct RegisterRequest: ControlRecord, Sendable {
	package var version: CapabilityVersion = .current
	package var nodeKey: NodePublicKey = .init(bytes: InlineArray(repeating: 0))
	package var oldNodeKey: NodePublicKey? = nil
	package var nlKey: NetworkLockPublicKey? = nil
	package var auth: RegisterAuth? = nil
	package var expiry: ControlTimestamp? = nil
	package var followup: String? = nil
	package var hostinfo: HostInfo = .init()
	package var ephemeral: Bool = false
	package var signatureType: SignatureType = .none
	package var timestamp: ControlTimestamp? = nil
	package var deviceCert: JSONBytes? = nil
	package var signature: JSONBytes? = nil
	package var nodeKeySignature: JSONBytes? = nil
	package var tailnet: String? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case version = "version"
		case nodeKey = "nodekey"
		case oldNodeKey = "oldnodekey"
		case nlKey = "nlkey"
		case auth = "auth"
		case expiry = "expiry"
		case followup = "followup"
		case hostinfo = "hostinfo"
		case ephemeral = "ephemeral"
		case signatureType = "signaturetype"
		case timestamp = "timestamp"
		case deviceCert = "devicecert"
		case signature = "signature"
		case nodeKeySignature = "nodekeysignature"
		case tailnet = "tailnet"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}

	package static var decodingDefault: Self {
		var value = Self()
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
		case .oldNodeKey:
			try oldNodeKey.merge(from: decoder, context: &context)
		case .nlKey:
			try nlKey.merge(from: decoder, context: &context)
		case .auth:
			try auth.merge(from: decoder, context: &context)
		case .expiry:
			try expiry.merge(from: decoder, context: &context)
		case .followup:
			try followup.merge(from: decoder, context: &context)
		case .hostinfo:
			try hostinfo.decodeField(default: HostInfo(), from: decoder, context: &context)
		case .ephemeral:
			try ephemeral.decodeField(default: false, from: decoder, context: &context)
		case .signatureType:
			try signatureType.decodeField(default: .none, from: decoder, context: &context)
		case .timestamp:
			try timestamp.merge(from: decoder, context: &context)
		case .deviceCert:
			try deviceCert.merge(from: decoder, context: &context)
		case .signature:
			try signature.merge(from: decoder, context: &context)
		case .nodeKeySignature:
			try nodeKeySignature.merge(from: decoder, context: &context)
		case .tailnet:
			try tailnet.merge(from: decoder, context: &context)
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
		try c.optional("OldNodeKey", oldNodeKey, ordinal: &ordinal, context: &context)
		try c.optional("NLKey", nlKey, ordinal: &ordinal, context: &context)
		try c.optional("Auth", auth, ordinal: &ordinal, context: &context)
		try c.optional("Expiry", expiry, ordinal: &ordinal, context: &context)
		try c.optional("Followup", followup, ordinal: &ordinal, context: &context)
		try c.field("Hostinfo", hostinfo, ordinal: &ordinal, context: &context)
		if ephemeral { try c.field("Ephemeral", ephemeral, ordinal: &ordinal, context: &context) }
		if signatureType != .none {
			try c.field("SignatureType", signatureType, ordinal: &ordinal, context: &context)
		}
		try c.optional("Timestamp", timestamp, ordinal: &ordinal, context: &context)
		try c.optional("DeviceCert", deviceCert, ordinal: &ordinal, context: &context)
		try c.optional("Signature", signature, ordinal: &ordinal, context: &context)
		try c.optional("NodeKeySignature", nodeKeySignature, ordinal: &ordinal, context: &context)
		try c.optional("Tailnet", tailnet, ordinal: &ordinal, context: &context)
	}
}
