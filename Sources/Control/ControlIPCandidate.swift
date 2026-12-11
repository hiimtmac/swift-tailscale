// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import Serialization
package import SerializationJSON

package struct ControlIPCandidate: ControlRecord, Sendable {
	package var ip: IPAddressText? = nil
	package var aceHost: String? = nil
	package var dialStartDelaySec: Double = 0
	package var dialTimeoutSec: Double = 0
	package var priority: Int64 = 0

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case ip = "ip"
		case aceHost = "acehost"
		case dialStartDelaySec = "dialstartdelaysec"
		case dialTimeoutSec = "dialtimeoutsec"
		case priority = "priority"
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
		case .ip:
			try ip.merge(from: decoder, context: &context)
		case .aceHost:
			try aceHost.merge(from: decoder, context: &context)
		case .dialStartDelaySec:
			try dialStartDelaySec.decodeField(default: 0, from: decoder, context: &context)
		case .dialTimeoutSec:
			try dialTimeoutSec.decodeField(default: 0, from: decoder, context: &context)
		case .priority:
			try priority.decodeField(default: 0, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		var ordinal = 0
		try c.optional("IP", ip, ordinal: &ordinal, context: &context)
		try c.optional("ACEHost", aceHost, ordinal: &ordinal, context: &context)
		try c.field("DialStartDelaySec", dialStartDelaySec, ordinal: &ordinal, context: &context)
		try c.field("DialTimeoutSec", dialTimeoutSec, ordinal: &ordinal, context: &context)
		try c.field("Priority", priority, ordinal: &ordinal, context: &context)
	}
}
