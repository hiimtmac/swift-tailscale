// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import NIOCore
import Testing

import PlatformLibc

@Suite("Native numeric socket addresses")
struct ControlSocketAddressTests {
	@Test(
		"Packed NIO addresses preserve family, numeric value and port",
		arguments: [
			"0.0.0.0", "127.0.0.1", "192.0.2.255", "255.255.255.255", "::", "::1",
			"::192.0.2.1", "::ffff:192.0.2.1", "2001:db8:1234:5678:90ab:cdef:102:304",
			"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		],
		[0, 443, 65535]
	)
	func numeric(
		text: String,
		port: Int
	) throws {
		let expected = try IPAddressText(text)
		let socket = try expected.socketAddress(port: port)
		#expect(socket.port == port)
		let actual = try IPAddressText(#require(socket.ipAddress))
		#expect(actual == expected)
		switch socket {
		case .v4: #expect(expected.isIPv4)
		case .v6: #expect(!expected.isIPv4)
		case .unixDomainSocket: Issue.record("An IP address became a Unix socket address")
		}
	}

	@Test("Numeric IPv6 scopes survive socket conversion including zero and maximum")
	func numericScopes() throws {
		for scope in [UInt32(0), 1, UInt32.max] {
			for text in ["fe80::1", "2001:db8::1", "::ffff:192.0.2.1"] {
				let address = try IPAddressText(text + "%" + String(scope))
				let socket = try address.socketAddress(port: 80)
				guard case .v6(let ipv6) = socket else {
					Issue.record("Lost IPv6 family")
					continue
				}
				#expect(ipv6.address.sin6_scope_id == scope)
				#expect(socket.port == 80)
			}
		}
		#expect(MemoryLayout<IPAddressText>.stride == 32)
		#expect(MemoryLayout<IPPrefixText>.stride == 32)
		#expect(MemoryLayout<SocketAddressText>.stride == 32)
	}

	@Test("Unknown or NUL-containing interface names never become an unscoped socket")
	func unknownScopes() throws {
		for zone in ["swift-tailscale-no-such-interface", "lo\0ignored", "4294967296"] {
			let ip = try IPAddressText("fe80::1%" + zone)
			#expect(throws: ControlJSONError.invalidJSON) { try ip.socketAddress(port: 80) }
		}
	}

	@Test("Named scopes resolve through the host interface table")
	func namedScopes() throws {
		#if os(Linux) || os(Android)
			let name = "lo"
		#else
			let name = "lo0"
		#endif
		let ip = try IPAddressText("fe80::1%" + name)
		let scope = try ip.scopeID()
		#expect(scope != 0)
		let socket = try ip.socketAddress(port: 80)
		guard case .v6(let ipv6) = socket else {
			Issue.record("Lost IPv6 family")
			return
		}
		#expect(ipv6.address.sin6_scope_id == scope)
	}

	@Test("Invalid native ports throw without trapping", arguments: [-1, 65536, Int.max])
	func invalidPort(_ port: Int) throws {
		let address = try IPAddressText("::1")
		#expect(throws: ControlJSONError.invalidJSON) { try address.socketAddress(port: port) }
	}
}
