// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wire spellings/defaults take precedence; see `Control.docc/ControlModels.md`.

import JSONSupport
package import NewCodable

package struct ControlDebug: ControlRecord, Sendable {
	package var sleepSeconds: Double = 0
	package var disableLogTail: Bool = false
	package var exit: Int64? = nil

	package init() {}

	package enum Field: String, CaseIterable, ControlRecordField {
		case sleepSeconds = "sleepseconds"
		case disableLogTail = "disablelogtail"
		case exit = "exit"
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
		case .sleepSeconds:
			try sleepSeconds.decodeField(default: 0, from: &decoder, context: &context)
		case .disableLogTail:
			try disableLogTail.decodeField(default: false, from: &decoder, context: &context)
		case .exit:
			try exit.merge(from: &decoder, context: &context)
		case .unknown: _ = try decoder.decode(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout JSONDirectEncoder.DictionaryEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		var ordinal = 0
		try c.field("SleepSeconds", sleepSeconds, ordinal: &ordinal, context: &context)
		try c.field("DisableLogTail", disableLogTail, ordinal: &ordinal, context: &context)
		try c.optional("Exit", exit, ordinal: &ordinal, context: &context)
	}
}
