// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
// Selected from tailscale.com v1.104.2 net/socks5/socks5_test.go,
// TestReadPassword; RFC 1928/1929 add fragmentation and malformed-input cases.
@Suite("tailscale.com/net/socks5")
struct SOCKSHandshakeTests {
	let credentials = ProxyCredentials(username: "foo", password: "bar")

	@Test("TestReadPassword: no authentication is rejected")
	func noAuthentication() throws(any Error) {
		let channel = EmbeddedChannel(handler: ByteToMessageHandler(SOCKSDecoder(credentials: credentials)))
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 0]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .reject(ByteBuffer(bytes: [5, 255])))
		_ = try channel.finish()
	}

	@Test(
		"TestReadPassword: both credential fields are checked",
		arguments: [("foo", "bar", true), ("foo", "not right", false), ("not right", "bar", false)]
	)
	func authentication(
		username: String,
		password: String,
		accepted: Bool
	) throws(any Error) {
		let channel = EmbeddedChannel(handler: ByteToMessageHandler(SOCKSDecoder(credentials: credentials)))
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 2]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .reply(ByteBuffer(bytes: [5, 2])))
		let bytes =
			[1, UInt8(username.utf8.count)] + Array(username.utf8) + [UInt8(password.utf8.count)] + Array(password.utf8)
		for byte in bytes { try channel.writeInbound(ByteBuffer(bytes: [byte])) }
		let expected = ByteBuffer(bytes: [1, accepted ? 0 : 1])
		#expect(try channel.readInbound(as: ProxyMessage.self) == (accepted ? .reply(expected) : .reject(expected)))
		_ = try channel.finish()
	}

	@Test(
		"RFC 1928 address types and coalesced tunnel data",
		arguments: [
			([UInt8(1), 100, 64, 0, 1], "100.64.0.1"),
			([UInt8(3), 4, 112, 101, 101, 114], "peer"),
			([UInt8(4), 0xfd, 0x7a] + [UInt8](repeating: 0, count: 13) + [1], "fd7a:0:0:0:0:0:0:1"),
		]
	)
	func address(
		bytes: [UInt8],
		hostname: String
	) throws(any Error) {
		let channel = EmbeddedChannel(handler: ByteToMessageHandler(SOCKSDecoder(credentials: credentials)))
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 2, 1, 3, 102, 111, 111, 3, 98, 97, 114]))
		_ = try channel.readInbound(as: ProxyMessage.self)
		_ = try channel.readInbound(as: ProxyMessage.self)
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 0] + bytes + [0, 80, 42]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .connect(.init(host: hostname, port: 80)))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .bytes(ByteBuffer(bytes: [42])))
		_ = try channel.finish()
	}

	@Test("BIND and UDP ASSOCIATE remain unsupported", arguments: [UInt8(2), 3])
	func unsupported(command: UInt8) throws(any Error) {
		let channel = EmbeddedChannel(handler: ByteToMessageHandler(SOCKSDecoder(credentials: credentials)))
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 2, 1, 3, 102, 111, 111, 3, 98, 97, 114]))
		_ = try channel.readInbound(as: ProxyMessage.self)
		_ = try channel.readInbound(as: ProxyMessage.self)
		try channel.writeInbound(ByteBuffer(bytes: [5, command, 0, 1, 100, 64, 0, 1, 0, 80]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .reject(ProxyProtocol.socks5.failureReply(code: 7)))
		_ = try channel.finish()
	}
}
