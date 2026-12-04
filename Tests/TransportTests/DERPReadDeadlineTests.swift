// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// D15: Go derp.Client.Recv's 120 s receive timeout (derp/derp_client.go).
import NIOCore
import NIOEmbedded
import Testing

@testable import TransportNative

@Suite("D15 DERP read deadline")
struct DERPReadDeadlineTests {
	@Test("Any received bytes defer the deadline; 120 silent seconds close the channel")
	func silenceCloses() throws {
		let loop = EmbeddedEventLoop()
		let channel = EmbeddedChannel(loop: loop)
		try DERPReadDeadline.install(on: channel)
		try channel.connect(to: SocketAddress(ipAddress: "192.0.2.1", port: 443)).wait()
		loop.advanceTime(by: .seconds(119))
		#expect(channel.isActive)
		// A keepalive's worth of bytes restarts the timer.
		try channel.writeInbound(ByteBuffer(bytes: [6, 0, 0, 0, 0]))
		_ = try channel.readInbound(as: ByteBuffer.self)
		loop.advanceTime(by: .seconds(119))
		#expect(channel.isActive)
		loop.advanceTime(by: .seconds(2))
		#expect(!channel.isActive)
		#expect(throws: DERPReadDeadline.Expired.self) { try channel.throwIfErrorCaught() }
		_ = try? channel.finish()
	}
}
