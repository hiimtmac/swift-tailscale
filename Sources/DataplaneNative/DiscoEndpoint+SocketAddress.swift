// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
package import Control
import ControlNative
import Dataplane
package import Disco
package import NIOCore

import PlatformLibc

extension Disco.Endpoint {
	/// Control scopes resolve at the local socket boundary, not while decoding JSON.
	package init(control: SocketAddressText) throws(ControlJSONError) {
		try self.init(address: control.ip.address, port: control.port, scopeID: control.ip.scopeID())
	}

	package init(socket: SocketAddress) throws(ControlJSONError) {
		guard let text = socket.ipAddress, let port = socket.port,
			let port = UInt16(exactly: port)
		else { throw .invalidJSON }
		let ip = try IPAddressText(text)
		let scope: UInt32
		if case .v6(let ipv6) = socket { scope = ipv6.address.sin6_scope_id } else { scope = 0 }
		self.init(address: ip.address, port: port, scopeID: scope)
	}

	package func socketAddress() throws(ControlJSONError) -> SocketAddress {
		let ip = address
		var number: UInt128 = 0
		for index in 0..<ip.byteCount { number = number << 8 | UInt128(ip[index]) }
		// A mapped address with a scope must keep its IPv6 family at the OS boundary.
		if ip.isIPv4, scopeID != 0 {
			number |= UInt128(0xffff) << 32
		}
		return try IPAddressText(
			number: number,
			isIPv4: ip.isIPv4 && scopeID == 0,
			zone: scopeID == 0 ? "" : String(scopeID)
		).socketAddress(port: Int(port))
	}
}
