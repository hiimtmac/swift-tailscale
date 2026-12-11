// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
import NIOPosix
@_spi(TestSupport) public import Tailscale
import Testing

/// Stops the loopback from delivering packets, as if every peer vanished at once.
@_spi(TestSupport) public typealias PacketGate = LoopbackPacketGate

/// A real core TCP stack with packet loopback for adapter tests and measurements.
/// No OS TCP socket or embedded NIO channel participates.
@_spi(TestSupport) public enum BridgeNodeFixture {
	/// `forwarded` is signalled for each batch the loopback forwards, so a test can
	/// observe that a dial has started without a wall-clock wait.
	public static func withNode(
		hostname: String? = nil,
		forwarded: AsyncStream<Void>.Continuation? = nil,
		gate: PacketGate? = nil,
		body: @Sendable (TailscaleNode) async throws(any Error) -> Void
	) async throws(any Error) {
		try await LoopbackTestSupport.withNode(hostname: hostname, forwarded: forwarded, gate: gate, body: body)
	}
}

/// One accepted and one dialed tailnet TCP stream on a ``BridgeNodeFixture`` node.
@_spi(TestSupport) public enum BridgeConnectionFixture {
	public static func withPair(
		server: @escaping @Sendable (borrowing TCPStream, any EventLoop) async throws(any Error) -> Void,
		client: @Sendable (borrowing TCPStream) async throws(any Error) -> Void
	) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			try await BridgeNodeFixture.withNode { node in
				let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 8090)
				try await node.withTCPListener(at: endpoint) { listener in
					let acceptor = listener.acceptor
					async let accepted: Void = acceptor.withConnection { stream in
						try await server(stream, loops.next())
					}
					try await node.withTCPConnection(to: endpoint, body: client)
					try await accepted
				}
			}
		} catch {
			do { try await loops.shutdownGracefully() } catch { Issue.record(error) }
			throw error
		}
		try await loops.shutdownGracefully()
	}

	public static func setup(_ channel: any Channel) -> EventLoopFuture<NIOAsyncChannel<ByteBuffer, ByteBuffer>> {
		channel.eventLoop.makeCompletedFuture {
			try NIOAsyncChannel(
				wrappingChannelSynchronously: channel,
				configuration: .init(isOutboundHalfClosureEnabled: true)
			)
		}
	}
}
