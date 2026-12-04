// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP

package import NIOCore
import NIOPosix
package import NIOSSL

/// One resolved endpoint's TLS and HTTP upgrade. Region selection and DNS policy
/// belong to the caller. The scoped operation owns and closes the connected socket.
package enum HTTPTransport {
	package typealias Socket = NIOAsyncChannel<ByteBuffer, ByteBuffer>

	/// Event-loop-only pipeline setup, also used by the in-memory fuzz transport.
	package static func configureHTTP(
		on channel: any Channel,
		authority: String,
		upgrade: DERPUpgrade = .derp
	) throws(ConnectionError) -> EventLoopFuture<Socket> {
		switch upgrade {
		case .derp: try HTTPUpgrade.install(on: channel, authority: authority)
		case .webSocket: try WebSocketUpgrade.install(on: channel, authority: authority)
		}
	}

	/// The injected timeout covers TCP, TLS and HTTP upgrade, not the caller's work.
	/// `serverName` supplies both certificate identity and HTTP authority even when
	/// `address` is an IP. Custom roots support local private CAs with full verification.
	package static func withConnection<C: Clock<Duration>, Value: Sendable>(
		to address: SocketAddress,
		serverName: String,
		trustRoots: NIOSSLTrustRoots = .default,
		clock: C,
		timeout: Duration = .seconds(10),
		_ body: (NIOAsyncChannelInboundStream<ByteBuffer>, NIOAsyncChannelOutboundWriter<ByteBuffer>)
			async throws(ConnectionError) -> Value
	) async throws(ConnectionError) -> Value {
		guard !Task.isCancelled else { throw .cancelled }
		guard let port = address.port, (1...65535).contains(port), timeout > .zero,
			!serverName.isEmpty,
			serverName.utf8.allSatisfy({ byte in
				// ASCII letters, digits, - and . only.
				(65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte)
					|| byte == 45 || byte == 46
			})
		else { throw .invalidEndpoint }
		let deadline = clock.now.advanced(by: timeout)
		let context: NIOSSLContext
		do {
			var config = TLSConfiguration.makeClientConfiguration()
			// Go crypto/tls clients require TLS 1.2; NIOSSL defaults to TLS 1.0.
			config.minimumTLSVersion = .tlsv12
			config.trustRoots = trustRoots
			config.applicationProtocols = ["http/1.1"]
			// Closing a scoped byte transport must not start a library-owned timer.
			// We send close_notify but do not wait for the peer to reciprocate.
			config.shutdownTimeout = .nanoseconds(0)
			context = try NIOSSLContext(configuration: config)
		} catch {
			throw .io(String(describing: error))
		}
		let authority = port == 443 ? serverName : "\(serverName):\(port)"
		let attempt = ConnectionAttempt()
		do {
			let socket = try await withThrowingTaskGroup(of: Socket.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try await withTaskCancellationHandler {
						try Task.checkCancellation()
						// NIO's connect timer is disabled in practice; the injected clock
						// owns the real deadline and cancellation closes even an early socket.
						let upgrade = try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
							.connectTimeout(.nanoseconds(.max))
							.channelOption(
								ChannelOptions.recvAllocator,
								value: FixedSizeRecvByteBufferAllocator(capacity: 16384)
							)
							.connect(to: address) { channel in
								channel.eventLoop.makeCompletedFuture {
									try attempt.register(channel)
									try channel.pipeline.syncOperations.addHandler(
										NIOSSLClientHandler(context: context, serverHostname: serverName)
									)
									return try configureHTTP(on: channel, authority: authority)
								}
							}
						return try await upgrade.get()
					} onCancel: {
						attempt.cancel()
					}
				}
				group.addTask {
					try await clock.sleep(until: deadline, tolerance: .zero)
					throw ConnectionError.timedOut
				}
				return try await group.next()!
			}
			try Task.checkCancellation()
			return try await socket.executeThenClose { inbound, outbound in
				try await body(inbound, outbound)
			}
		} catch {
			attempt.cancel()
			if Task.isCancelled { throw .cancelled }
			if let error = error as? ConnectionError { throw error }
			throw .io(String(describing: error))
		}
	}
}
