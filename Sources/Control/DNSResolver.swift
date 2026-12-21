// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

package struct DNSResolver: ControlRecord, Equatable, Sendable {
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

	package mutating func decodeField<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		_ field: Field,
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) {
		switch field {
		case .addr:
			try addr.decodeField(default: .other(""), from: decoder, context: &context)
		case .bootstrapResolution:
			try bootstrapResolution.decodeField(default: [], from: decoder, context: &context)
		case .useWithExitNode:
			try useWithExitNode.decodeField(default: false, from: decoder, context: &context)
		case .unknown: _ = try decoder.deserialize(JSONIgnoredValue.self)
		}
	}

	package func encodeFields(
		to c: inout some JSONDictionarySerializer & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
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
