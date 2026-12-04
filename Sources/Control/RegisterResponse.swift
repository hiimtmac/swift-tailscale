// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import NewCodable

package struct RegisterResponse: ControlRecord, Sendable {
	package var user: User = .init()
	package var login: Login = .init()
	package var nodeKeyExpired: Bool = false
	package var machineAuthorized: Bool = false
	package var authUrl: String = ""
	package var nodeKeySignature: JSONBytes? = nil
	package var error: String = ""

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case user = "user"
		case login = "login"
		case nodeKeyExpired = "nodekeyexpired"
		case machineAuthorized = "machineauthorized"
		case authUrl = "authurl"
		case nodeKeySignature = "nodekeysignature"
		case error = "error"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}

	package static var decodingDefault: Self {
		Self()
	}

	package mutating func decodeField<D: JSONDecoderProtocol & ~Escapable>(
		_ field: Field,
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		switch field {
		case .user:
			try user.decodeField(default: User(), from: &decoder, context: &context)
		case .login:
			try login.decodeField(default: Login(), from: &decoder, context: &context)
		case .nodeKeyExpired:
			try nodeKeyExpired.decodeField(default: false, from: &decoder, context: &context)
		case .machineAuthorized:
			try machineAuthorized.decodeField(default: false, from: &decoder, context: &context)
		case .authUrl:
			try authUrl.decodeField(default: "", from: &decoder, context: &context)
		case .nodeKeySignature:
			try nodeKeySignature.merge(from: &decoder, context: &context)
		case .error:
			try error.decodeField(default: "", from: &decoder, context: &context)
		case .unknown: _ = try decoder.decode(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout JSONDirectEncoder.DictionaryEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		var ordinal = 0
		try c.field("User", user, ordinal: &ordinal, context: &context)
		try c.field("Login", login, ordinal: &ordinal, context: &context)
		try c.field("NodeKeyExpired", nodeKeyExpired, ordinal: &ordinal, context: &context)
		try c.field("MachineAuthorized", machineAuthorized, ordinal: &ordinal, context: &context)
		try c.field("AuthURL", authUrl, ordinal: &ordinal, context: &context)
		try c.optional("NodeKeySignature", nodeKeySignature, ordinal: &ordinal, context: &context)
		try c.field("Error", error, ordinal: &ordinal, context: &context)
	}
}
