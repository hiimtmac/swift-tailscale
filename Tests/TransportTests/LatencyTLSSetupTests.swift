// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Regression for the latency checker's public-map cancellation/setup race.
import NIOCore
import NIOEmbedded
import NIOSSL
import Testing
@testable import TransportNative

@testable import Transport

@Suite("Latency TLS setup ownership")
struct LatencyTLSSetupTests {
	@Test("A channel closed before TLS setup fails without leaking a handshake promise")
	func closedChannel() throws {
		let channel = EmbeddedChannel()
		try channel.close().wait()
		let context = try NIOSSLContext(configuration: .makeClientConfiguration())
		#expect(throws: NetworkCheckError.io) {
			try HTTPSProbe.configure(on: channel, context: context, serverName: "localhost")
		}
		_ = try channel.finish(acceptAlreadyClosed: true)
	}

	@Test("A TLS constructor failure settles the promise created for setup")
	func invalidName() throws {
		let channel = EmbeddedChannel()
		try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 443)).wait()
		let context = try NIOSSLContext(configuration: .makeClientConfiguration())
		#expect(throws: NetworkCheckError.io) {
			try HTTPSProbe.configure(
				on: channel,
				context: context,
				serverName: String(repeating: "a", count: 256)
			)
		}
		_ = try channel.finish(acceptAlreadyClosed: true)
	}

	@Test("Removing a handshake handler before completion settles its promise")
	func removedHandler() throws {
		let channel = EmbeddedChannel()
		try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 443)).wait()
		let promise = channel.eventLoop.makePromise(of: Void.self)
		try channel.pipeline.syncOperations.addHandler(LatencyTLSHandshake(promise), name: "handshake")
		try channel.pipeline.removeHandler(name: "handshake").wait()
		#expect(throws: NetworkCheckError.io) { try promise.futureResult.wait() }
		_ = try channel.finish(acceptAlreadyClosed: true)
	}
}
