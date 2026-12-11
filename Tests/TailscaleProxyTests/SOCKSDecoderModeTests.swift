// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy

// The decoder's no-authentication and UDP ASSOCIATE modes, which only a
// Go-compatible SOCKS5 server selects (tailscale.com net/socks5
// TestRead and TestUDP request shapes). The managed proxy keeps password
// authentication and CONNECT only.
@Suite("SOCKS decoder modes")
struct SOCKSDecoderModeTests {
	@Test("TestRead: without authentication, method 0 is chosen and CONNECT is decoded")
	func noAuthentication() throws(any Error) {
		let channel = EmbeddedChannel(
			handler: ByteToMessageHandler(SOCKSDecoder(authentication: .none, allowsUDPAssociate: true))
		)
		try channel.writeInbound(ByteBuffer(bytes: [5, 2, 2, 0]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .reply(ByteBuffer(bytes: [5, 0])))
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 0, 3, 7] + Array("example".utf8) + [0, 80, 9]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .connect(.init(host: "example", port: 80)))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .bytes(ByteBuffer(bytes: [9])))
		_ = try channel.finish()
	}

	@Test("A client offering only password authentication is refused when none is configured")
	func noAcceptableMethod() throws(any Error) {
		let channel = EmbeddedChannel(
			handler: ByteToMessageHandler(SOCKSDecoder(authentication: .none, allowsUDPAssociate: false))
		)
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 2]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .reject(ByteBuffer(bytes: [5, 255])))
		_ = try channel.finish()
	}

	@Test("TestUDP: UDP ASSOCIATE is decoded, including the usual 0.0.0.0:0 source")
	func associate() throws(any Error) {
		let channel = EmbeddedChannel(
			handler: ByteToMessageHandler(SOCKSDecoder(authentication: .none, allowsUDPAssociate: true))
		)
		try channel.writeInbound(ByteBuffer(bytes: [5, 1, 0]))
		_ = try channel.readInbound(as: ProxyMessage.self)
		try channel.writeInbound(ByteBuffer(bytes: [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
		#expect(try channel.readInbound(as: ProxyMessage.self) == .associate(.init(host: "0.0.0.0", port: 0)))
		_ = try channel.finish()
	}

	@Test("Without UDP ASSOCIATE, and in the managed proxy's form, the command is not supported")
	func associateRejected() throws(any Error) {
		for decoder in [
			SOCKSDecoder(authentication: .none, allowsUDPAssociate: false),
			SOCKSDecoder(credentials: ProxyCredentials(username: "u", password: "p")),
		] {
			let channel = EmbeddedChannel(handler: ByteToMessageHandler(decoder))
			let managed: Bool
			if case .password = decoder.authentication { managed = true } else { managed = false }
			try channel.writeInbound(ByteBuffer(bytes: managed ? [5, 1, 2] : [5, 1, 0]))
			_ = try channel.readInbound(as: ProxyMessage.self)
			if managed {
				try channel.writeInbound(ByteBuffer(bytes: [1, 1, UInt8(ascii: "u"), 1, UInt8(ascii: "p")]))
				#expect(try channel.readInbound(as: ProxyMessage.self) == .reply(ByteBuffer(bytes: [1, 0])))
			}
			try channel.writeInbound(ByteBuffer(bytes: [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]))
			#expect(try channel.readInbound(as: ProxyMessage.self) == .reject(SOCKSReply.failure(code: 7)))
			_ = try channel.finish()
		}
	}
}
