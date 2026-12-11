// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct ClientVersion: ControlRecord, Sendable {
	package var runningLatest: Bool = false
	package var latestVersion: String = ""
	package var urgentSecurityUpdate: Bool = false
	package var notify: Bool = false
	package var notifyUrl: String = ""
	package var notifyText: String = ""

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case runningLatest = "runninglatest"
		case latestVersion = "latestversion"
		case urgentSecurityUpdate = "urgentsecurityupdate"
		case notify = "notify"
		case notifyUrl = "notifyurl"
		case notifyText = "notifytext"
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
		case .runningLatest:
			try runningLatest.decodeField(default: false, from: decoder, context: &context)
		case .latestVersion:
			try latestVersion.decodeField(default: "", from: decoder, context: &context)
		case .urgentSecurityUpdate:
			try urgentSecurityUpdate.decodeField(default: false, from: decoder, context: &context)
		case .notify:
			try notify.decodeField(default: false, from: decoder, context: &context)
		case .notifyUrl:
			try notifyUrl.decodeField(default: "", from: decoder, context: &context)
		case .notifyText:
			try notifyText.decodeField(default: "", from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.field("RunningLatest", runningLatest, ordinal: &ordinal, context: &context)
		try c.field("LatestVersion", latestVersion, ordinal: &ordinal, context: &context)
		try c.field("UrgentSecurityUpdate", urgentSecurityUpdate, ordinal: &ordinal, context: &context)
		try c.field("Notify", notify, ordinal: &ordinal, context: &context)
		try c.optional("NotifyUrl", notifyUrl, ordinal: &ordinal, context: &context)
		try c.field("NotifyText", notifyText, ordinal: &ordinal, context: &context)
	}
}
