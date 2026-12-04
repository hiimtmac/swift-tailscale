// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import NewCodable

package struct DNSResolver: ControlRecord, Sendable {
	package var addr: DNSResolverAddress
	package var bootstrapResolution: [IPAddressText] = []
	package var useWithExitNode = false

	package init(addr: DNSResolverAddress) {
		self.addr = addr
	}

	package enum Field: String, CaseIterable, ControlRecordField {
		case addr = "addr"
		case bootstrapResolution = "bootstrapresolution"
		case useWithExitNode = "usewithexitnode"
		case unknown = ""
		package static let knownFields = Self.allCases
		package static let fieldIndex = ControlFieldIndex(knownFields)
	}
	package static var decodingDefault: Self { Self(addr: .other("")) }

	package mutating func decodeField<D: JSONDecoderProtocol & ~Escapable>(
		_ field: Field,
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) {
		switch field {
		case .addr:
			try addr.decodeField(default: .other(""), from: &decoder, context: &context)
		case .bootstrapResolution:
			try bootstrapResolution.decodeField(default: [], from: &decoder, context: &context)
		case .useWithExitNode:
			try useWithExitNode.decodeField(default: false, from: &decoder, context: &context)
		case .unknown: _ = try decoder.decode(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout JSONDirectEncoder.DictionaryEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		var ordinal = 0
		try c.field("Addr", addr, ordinal: &ordinal, context: &context)
		if !bootstrapResolution.isEmpty {
			try c.field("BootstrapResolution", bootstrapResolution, ordinal: &ordinal, context: &context)
		}
		if useWithExitNode {
			try c.field("UseWithExitNode", useWithExitNode, ordinal: &ordinal, context: &context)
		}
	}
}
