// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Netstack
import Tailscale

/// IPv4 destinations cross the IPv6-only tunnel inside 64:ff9b::/96 (RFC 6052).
/// Clients map them before sending; servers report them unmapped, as Go does.
enum NAT64 {
	static let prefix: [UInt8] = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]

	/// The tunnel address for `address`: IPv4 inside the prefix, IPv6 unchanged.
	static func tunnel(_ address: Tailscale::IPAddress) -> BART::IPAddress {
		guard case .v4(let bytes) = address.raw else { return address.raw }
		var mapped = InlineArray<16, UInt8>(repeating: 0)
		for index in 0..<12 { mapped[index] = prefix[index] }
		for index in 0..<4 { mapped[12 + index] = bytes[index] }
		return .v6(mapped)
	}

	/// The application's view of a tunnel address: IPv4 for one in the prefix.
	static func application(_ address: BART::IPAddress) -> Tailscale::IPAddress {
		guard case .v6(let bytes) = address, (0..<12).allSatisfy({ bytes[$0] == prefix[$0] }) else {
			return Tailscale::IPAddress(address)
		}
		return Tailscale::IPAddress(.v4([bytes[12], bytes[13], bytes[14], bytes[15]]))
	}

	static func application(_ endpoint: TCPEndpoint) -> SocketEndpoint {
		SocketEndpoint(address: application(endpoint.address), port: endpoint.port)
	}

	static func application(_ endpoint: UDPEndpoint) -> SocketEndpoint {
		SocketEndpoint(address: application(endpoint.address), port: endpoint.port)
	}
}
