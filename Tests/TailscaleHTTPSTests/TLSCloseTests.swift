// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import NIOSSL
import NIOTLS
import Synchronization
import TailscaleHTTPS
import TailscaleNIO
import Testing

// NS1: NIOSSL 2.37.6 ignores the peer's close_notify once its own shutdown has
// started when remote half-closure is allowed, then reports the peer's FIN as
// a ragged EOF. A one-hour shutdown timeout keeps that timer out of the result.
// Both ends install TLS through the public custom-TLS helpers (A17).
@Suite("Bridged TLS close after a local shutdown", .timeLimit(.minutes(1)))
struct TLSCloseTests {
	@Test(
		"A peer's close_notify completes a shutdown we started; a bare FIN stays unclean",
		arguments: [true, false]
	)
	func closeAfterLocalShutdown(peerSendsCloseNotify: Bool) async throws(any Error) {
		let ca = try NIOSSLCertificate(bytes: Array(TLSFixtures.ca.utf8), format: .pem)
		var server = try TLSConfiguration.makeServerConfiguration(
			certificateChain: [
				.certificate(NIOSSLCertificate(bytes: Array(TLSFixtures.certificate.utf8), format: .pem))
			],
			privateKey: .privateKey(NIOSSLPrivateKey(bytes: Array(TLSFixtures.privateKey.utf8), format: .pem))
		)
		server.shutdownTimeout = .hours(1)
		let serverContext = try NIOSSLContext(configuration: server)
		var client = TLSConfiguration.makeClientConfiguration()
		client.trustRoots = .certificates([ca])
		let clientContext = try NIOSSLContext(configuration: client)
		let completed = ShutdownRecorder()
		try await BridgeConnectionFixture.withPair { stream, loop in
			var failure: ChannelBridgeFailure?
			do throws(ChannelBridgeFailure) {
				try await TCPChannelBridge().withChannel(
					stream: stream,
					on: loop,
					setup: { channel in
						channel.eventLoop.makeCompletedFuture {
							try TCPChannelBridge.addTLSServerHandlers(to: channel, context: serverContext)
							try channel.pipeline.syncOperations.addHandler(completed)
							return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
						}
					},
					body: { connection in
						// Returning from the loop ends the inbound stream, so NIO stops
						// requesting reads while TLS shutdown waits for the peer.
						try await connection.executeThenClose { inbound, outbound in
							for try await bytes in inbound {
								try await outbound.write(bytes)
								return
							}
						}
						try await connection.channel.closeFuture.get()
					}
				)
			} catch {
				if peerSendsCloseNotify { throw error }
				failure = error
			}
			if !peerSendsCloseNotify {
				guard case .transport(let cause) = failure else {
					Issue.record("Expected a transport failure, got \(String(describing: failure))")
					return
				}
				#expect(cause as? NIOSSLError == .uncleanShutdown)
			}
		} client: { stream in
			let dropper = CloseNotifyDropper(enabled: !peerSendsCloseNotify)
			try await TCPChannelBridge().withChannel(
				stream: stream,
				on: MultiThreadedEventLoopGroup.singleton.next(),
				setup: { channel in
					channel.eventLoop.makeCompletedFuture {
						// The dropper sits below TLS: outbound bytes pass TLS, then it.
						try channel.pipeline.syncOperations.addHandler(dropper)
						try TCPChannelBridge.addTLSClientHandlers(
							to: channel,
							context: clientContext,
							serverHostname: "localhost"
						)
						try channel.pipeline.syncOperations.addHandler(dropper.arm)
						return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
					}
				},
				body: { connection in
					try await connection.executeThenClose { inbound, outbound in
						try await outbound.write(ByteBuffer(string: "tailnet TLS"))
						var echoed = ""
						for try await bytes in inbound { echoed += String(buffer: bytes) }
						#expect(echoed == "tailnet TLS")
					}
				}
			)
		}
		#expect(completed.seen.withLock { $0 } == peerSendsCloseNotify)
	}
}

/// Records the server's TLS `shutdownCompleted` event.
private final class ShutdownRecorder: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	let seen = Mutex(false)

	func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
		if case .shutdownCompleted? = event as? TLSUserEvent { seen.withLock { $0 = true } }
		context.fireUserInboundEventTriggered(event)
	}
}

/// Below the client's TLS handler: once the server's close_notify has arrived,
/// discards the client's encrypted reply so only TCP FIN reaches the server.
private final class CloseNotifyDropper: ChannelOutboundHandler, Sendable {
	typealias OutboundIn = ByteBuffer
	let enabled: Bool
	let armed = Mutex(false)
	var arm: Arm { Arm(dropper: self) }

	init(enabled: Bool) {
		self.enabled = enabled
	}

	func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
		if armed.withLock({ $0 }) {
			promise?.succeed(())
		} else {
			context.write(data, promise: promise)
		}
	}

	/// Above TLS, where NIOSSL reports the server's close_notify as input closed.
	final class Arm: ChannelInboundHandler, Sendable {
		typealias InboundIn = ByteBuffer
		let dropper: CloseNotifyDropper

		init(dropper: CloseNotifyDropper) {
			self.dropper = dropper
		}

		func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
			if dropper.enabled, case .inputClosed? = event as? ChannelEvent { dropper.armed.withLock { $0 = true } }
			context.fireUserInboundEventTriggered(event)
		}
	}
}
