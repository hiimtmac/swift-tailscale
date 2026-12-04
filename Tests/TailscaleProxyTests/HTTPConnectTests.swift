// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
@Suite("RFC 9110 CONNECT and RFC 7617 authentication")
struct HTTPConnectTests {
	let credentials = ProxyCredentials(username: "foo", password: "bar")

	@Test(
		"Original authority and early tunnel bytes survive the HTTP decoder",
		arguments: ["peer:443", "100.64.0.1:443", "[fd7a::1]:443"]
	)
	func authority(_ authority: String) throws(any Error) {
		let channel = EmbeddedChannel()
		try HTTPConnectHandler.install(on: channel, credentials: credentials)
		let request =
			"CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n"
		for byte in request.utf8 { try channel.writeInbound(ByteBuffer(bytes: [byte])) }
		channel.embeddedEventLoop.run()
		let hostname = authority == "[fd7a::1]:443" ? "fd7a::1" : String(authority.dropLast(4))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .connect(.init(host: hostname, port: 443)))
		try channel.writeInbound(ByteBuffer(bytes: [22, 3, 1]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .bytes(ByteBuffer(bytes: [22, 3, 1])))
		_ = try channel.finish()
	}

	@Test("Coalesced CONNECT payload is delivered before a same-turn FIN", arguments: [7, 16_384])
	func coalescedEOF(length: Int) throws(any Error) {
		let channel = EmbeddedChannel()
		try HTTPConnectHandler.install(on: channel, credentials: credentials)
		var request = ByteBuffer(
			string: "CONNECT peer:80 HTTP/1.1\r\nHost: peer\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n"
		)
		let payload = ByteBuffer(repeating: 42, count: length)
		request.writeImmutableBuffer(payload)
		try channel.writeInbound(request)
		channel.pipeline.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
		channel.embeddedEventLoop.run()
		#expect(try channel.readInbound(as: ProxyMessage.self) == .connect(.init(host: "peer", port: 80)))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .bytes(payload))
		_ = try channel.finish()
	}

	@Test("AHC 1.37.0 sends Host without the CONNECT destination port")
	func ahcHost() throws(any Error) {
		let channel = EmbeddedChannel()
		try HTTPConnectHandler.install(on: channel, credentials: credentials)
		try channel.writeInbound(
			ByteBuffer(
				string: "CONNECT peer:8443 HTTP/1.1\r\nHost: peer\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n"
			)
		)
		channel.embeddedEventLoop.run()
		#expect(try channel.readInbound(as: ProxyMessage.self) == .connect(.init(host: "peer", port: 8443)))
		_ = try channel.finish()
	}

	@Test("Apple URLSession sends an IPv6 CONNECT target without brackets")
	func appleUnbracketedIPv6() throws(any Error) {
		let channel = EmbeddedChannel()
		try HTTPConnectHandler.install(on: channel, credentials: credentials)
		// Captured from URLSession with ProxyConfiguration(httpCONNECTProxy:) on macOS 27.2.
		try channel.writeInbound(
			ByteBuffer(
				string: "CONNECT fd7a:115c:a1e0::1:9080 HTTP/1.1\r\nHost: fd7a:115c:a1e0::1:9080\r\n"
					+ "Proxy-Authorization: Basic Zm9vOmJhcg==\r\nProxy-Connection: keep-alive\r\n\r\n"
			)
		)
		channel.embeddedEventLoop.run()
		#expect(
			try channel.readInbound(as: ProxyMessage.self) == .connect(.init(host: "fd7a:115c:a1e0::1", port: 9080))
		)
		_ = try channel.finish()
	}

	@Test(
		"Missing or duplicate credentials, bodies and non-CONNECT methods are rejected",
		arguments: [
			("CONNECT peer:443 HTTP/1.1\r\nHost: peer:443\r\n\r\n", "407"),
			("GET / HTTP/1.1\r\nHost: peer\r\n\r\n", "405"),
			(
				"CONNECT peer:443 HTTP/1.1\r\nHost: peer:443\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nContent-Length: 1\r\n\r\nx",
				"400"
			),
			(
				"CONNECT peer:443 HTTP/1.1\r\nHost: peer:443\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
				"407"
			),
			(
				"CONNECT user@peer:443 HTTP/1.1\r\nHost: peer:443\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\n\r\n",
				"400"
			),
		]
	)
	func rejected(
		request: String,
		status: String
	) throws(any Error) {
		let channel = EmbeddedChannel()
		try HTTPConnectHandler.install(on: channel, credentials: credentials)
		try channel.writeInbound(ByteBuffer(string: request))
		guard case .reject(let reply) = try channel.readInbound(as: ProxyMessage.self) else {
			Issue.record("Expected a rejected request")
			return
		}
		#expect(String(decoding: reply.readableBytesView, as: UTF8.self).hasPrefix("HTTP/1.1 \(status)"))
		_ = try channel.finish()
	}
}
