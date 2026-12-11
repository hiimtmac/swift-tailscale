// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization
package import SerializationJSON

package protocol IPFamily: Sendable { static var isIPv4: Bool { get } }
package enum IPv4Family: IPFamily { package static var isIPv4: Bool { true } }
package enum IPv6Family: IPFamily { package static var isIPv4: Bool { false } }
package enum DerpIPUsage<Family: IPFamily>: ControlScalar, Sendable, Equatable {
	case disabled
	case useDNS
	case fixed(IPAddressText)

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		if try decoder.deserializeNil() { return .useDNS }
		let text = try decoder.deserialize(String.self)
		if text.isEmpty { return .useDNS }
		if let ip = try? IPAddressText(text), ip.isIPv4 == Family.isIPv4 { return .fixed(ip) }
		return .disabled
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		switch self {
		case .disabled: try encoder.serialize("none")
		case .useDNS: try encoder.serialize("")
		case .fixed(let ip): try encoder.serialize(ip.text)
		}
	}
}
package typealias DerpIPv4Usage = DerpIPUsage<IPv4Family>
package typealias DerpIPv6Usage = DerpIPUsage<IPv6Family>
