// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import NIOCore

import PlatformLibc

extension IPAddressText {
	/// Native dialing uses the numeric address directly, without a text round-trip.
	package func socketAddress(port: Int) throws(ControlJSONError) -> SocketAddress {
		guard UInt16(exactly: port) != nil else { throw .invalidJSON }
		var packed = ByteBuffer()
		if isIPv4 {
			packed.writeInteger(UInt32(truncatingIfNeeded: number), endianness: .big)
		} else {
			packed.writeInteger(number, endianness: .big)
		}
		do {
			let socket = try SocketAddress(packedIPAddress: packed, port: port)
			guard !zone.isEmpty else { return socket }
			let scope = try scopeID()
			guard case .v6(let ipv6) = socket else { throw ControlJSONError.invalidJSON }
			var address = ipv6.address
			address.sin6_scope_id = scope
			return SocketAddress(address)
		} catch {
			throw .invalidJSON
		}
	}

	/// Numeric scopes are already interface indices. NIO resolves names through
	/// its numeric-host OS boundary; never reinterpret an unknown name as scope 0.
	package func scopeID() throws(ControlJSONError) -> UInt32 {
		if zone.isEmpty { return 0 }
		if let numeric = UInt32(zone), zone.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) {
			return numeric
		}
		guard !zone.utf8.contains(0) else { throw .invalidJSON }
		do {
			let socket = try SocketAddress(ipAddress: "fe80::1%" + zone, port: 0)
			guard case .v6(let ipv6) = socket else { throw ControlJSONError.invalidJSON }
			return ipv6.address.sin6_scope_id
		} catch {
			throw .invalidJSON
		}
	}
}
