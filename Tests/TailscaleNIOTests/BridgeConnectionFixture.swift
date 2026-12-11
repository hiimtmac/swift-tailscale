// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import Tailscale
import Testing

enum BridgeConnectionFixture {
	static func withPair(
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

	static func setup(_ channel: any Channel) -> EventLoopFuture<NIOAsyncChannel<ByteBuffer, ByteBuffer>> {
		channel.eventLoop.makeCompletedFuture {
			try NIOAsyncChannel(
				wrappingChannelSynchronously: channel,
				configuration: .init(isOutboundHalfClosureEnabled: true)
			)
		}
	}
}
