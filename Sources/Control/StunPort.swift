// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
package import SerializationJSON

package enum StunPort: ControlScalar, Sendable, Equatable {
	case disabled
	case port(UInt16)

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return .port(3478) }
		switch try CheckedJSONInteger<Int>.decodeValue(from: decoder) {
		case 0: return .port(3478)
		case -1: return .disabled
		case let value where (1...65535).contains(value): return .port(UInt16(value))
		// Go's netcheck nodeAddrPort disables STUN for any port outside
		// 0...65535 instead of rejecting the DERP map.
		default: return .disabled
		}
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		switch self {
		case .disabled: try encoder.serialize(-1)
		case .port(let port): try encoder.serialize(port == 3478 ? 0 : Int(port))
		}
	}
}
