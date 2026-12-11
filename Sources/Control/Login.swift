// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct Login: ControlRecord, Sendable {
	package var id: Int64 = 0
	package var provider: String = ""
	package var loginName: String = ""
	package var displayName: String = ""
	package var profilePicUrl: String = ""

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case id = "id"
		case provider = "provider"
		case loginName = "loginname"
		case displayName = "displayname"
		case profilePicUrl = "profilepicurl"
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
		case .id:
			try id.decodeField(default: 0, from: decoder, context: &context)
		case .provider:
			try provider.decodeField(default: "", from: decoder, context: &context)
		case .loginName:
			try loginName.decodeField(default: "", from: decoder, context: &context)
		case .displayName:
			try displayName.decodeField(default: "", from: decoder, context: &context)
		case .profilePicUrl:
			try profilePicUrl.decodeField(default: "", from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("ID", id, ordinal: &ordinal, context: &context)
		try c.field("Provider", provider, ordinal: &ordinal, context: &context)
		try c.field("LoginName", loginName, ordinal: &ordinal, context: &context)
		try c.field("DisplayName", displayName, ordinal: &ordinal, context: &context)
		try c.field("ProfilePicURL", profilePicUrl, ordinal: &ordinal, context: &context)
	}
}
