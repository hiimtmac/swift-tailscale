// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
@Suite("Managed proxy hostile handshake boundaries")
struct ProxyMalformedTests {
	let credentials = ProxyCredentials(username: "foo", password: "bar")
	let authenticated: [UInt8] = [5, 1, 2, 1, 3, 102, 111, 111, 3, 98, 97, 114]

	@Test(
		"Invalid SOCKS version, reserved byte, address kind, port and hostname",
		arguments: [
			[UInt8(4), 1, 0, 1, 100, 64, 0, 1, 0, 80],
			[UInt8(5), 1, 1, 1, 100, 64, 0, 1, 0, 80],
			[UInt8(5), 1, 0, 9],
			[UInt8(5), 1, 0, 1, 100, 64, 0, 1, 0, 0],
			[UInt8(5), 1, 0, 3, 0, 0, 80],
			[UInt8(5), 1, 0, 3, 1, 0xff, 0, 80],
		]
	)
	func socksRequest(_ bytes: [UInt8]) throws(any Error) {
		let channel = EmbeddedChannel(
			handler: ByteToMessageHandler(SOCKSDecoder(credentials: credentials), maximumBufferSize: 513)
		)
		try channel.writeInbound(ByteBuffer(bytes: authenticated))
		_ = try channel.readInbound(as: ProxyMessage.self)
		_ = try channel.readInbound(as: ProxyMessage.self)
		try channel.writeInbound(ByteBuffer(bytes: bytes))
		guard case .reject = try channel.readInbound(as: ProxyMessage.self) else {
			Issue.record("Malformed request was not rejected")
			return
		}
		#expect(try channel.readInbound(as: ProxyMessage.self) == nil)
		_ = try channel.finish()
	}

	@Test("Every truncated prefix stops before a destination is emitted")
	func truncated() throws(any Error) {
		let bytes = authenticated + [5, 1, 0, 3, 4, 112, 101, 101, 114, 0, 80]
		for length in 0..<bytes.count {
			let channel = EmbeddedChannel(handler: ByteToMessageHandler(SOCKSDecoder(credentials: credentials)))
			try channel.writeInbound(ByteBuffer(bytes: bytes.prefix(length)))
			while let message = try channel.readInbound(as: ProxyMessage.self) {
				if case .connect = message { Issue.record("Truncated prefix \(length) emitted a destination") }
			}
			_ = try channel.finish()
		}
	}

	@Test(
		"HTTP byte/field limits, conflicting authority, framing and auth failures",
		arguments: [
			"CONNECT peer:80 HTTP/1.1\r\nHost: other\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT peer:80 HTTP/1.1\r\nHost: peer\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nTransfer-Encoding: chunked\r\n\r\n",
			"CONNECT peer:80 HTTP/1.1\r\nHost: peer\r\nProxy-Authorization: Basic incorrect\r\n\r\n",
			"CONNECT peer HTTP/1.1\r\nHost: peer\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT [fd7a::1%zone]:80 HTTP/1.1\r\nHost: [fd7a::1%zone]\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT fd7a::1 HTTP/1.1\r\nHost: fd7a::1\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT fd7a::1:80 HTTP/1.1\r\nHost: [fd7a::1]:80\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT peer:x:80 HTTP/1.1\r\nHost: peer:x:80\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT 100.64.0.1:80:80 HTTP/1.1\r\nHost: 100.64.0.1:80:80\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
			"CONNECT peer:80 HTTP/1.1\r\nHost: peer\r\nX: " + String(repeating: "x", count: 8192),
			"CONNECT peer:80 HTTP/1.1\r\nHost: peer\r\n" + String(repeating: "X: value\r\n", count: 33) + "\r\n",
		]
	)
	func httpRequest(_ text: String) throws(any Error) {
		let channel = EmbeddedChannel()
		try HTTPConnectHandler.install(on: channel, credentials: credentials)
		for byte in text.utf8 { try channel.writeInbound(ByteBuffer(bytes: [byte])) }
		guard case .reject = try channel.readInbound(as: ProxyMessage.self) else {
			Issue.record("Malformed HTTP request was not rejected")
			return
		}
		#expect(try channel.readInbound(as: ProxyMessage.self) == nil)
		_ = try channel.finish()
	}
}
