// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

package protocol IPFamily: Sendable { static var isIPv4: Bool { get } }
package enum IPv4Family: IPFamily { package static var isIPv4: Bool { true } }
package enum IPv6Family: IPFamily { package static var isIPv4: Bool { false } }
package enum DerpIPUsage<Family: IPFamily>: ControlScalar, Sendable, Equatable {
	case disabled
	case useDNS
	case fixed(IPAddressText)

	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		if try decoder.decodeNil() { return .useDNS }
		let text = try decoder.decode(String.self)
		if text.isEmpty { return .useDNS }
		if let ip = try? IPAddressText(text), ip.isIPv4 == Family.isIPv4 { return .fixed(ip) }
		return .disabled
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		switch self {
		case .disabled: try encoder.encode("none")
		case .useDNS: try encoder.encode("")
		case .fixed(let ip): try encoder.encode(ip.text)
		}
	}
}
package typealias DerpIPv4Usage = DerpIPUsage<IPv4Family>
package typealias DerpIPv6Usage = DerpIPUsage<IPv6Family>
