// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
enum ProxyFixture {
	static func withProxy(
		protocol protocolKind: ProxyProtocol,
		ipv6: Bool = false,
		body: @Sendable (TailscaleNode, LocalProxy, SocketAddress, any EventLoopGroup) async throws(any Error) -> Void
	) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			try await BridgeNodeFixture.withNode { node in
				let proxy = LocalProxy(protocol: protocolKind)
				let (ready, signal) = AsyncStream<SocketAddress>.makeStream(bufferingPolicy: .bufferingNewest(1))
				try await withThrowingTaskGroup(of: Void.self) { tasks in
					defer { tasks.cancelAll(); signal.finish() }
					tasks.addTask {
						try await proxy.run(node: node, on: loops, ipv6: ipv6) {
							signal.yield($0)
						}
					}
					var readiness = ready.makeAsyncIterator()
					let address = try #require(await readiness.next())
					try await body(node, proxy, address, loops)
					await proxy.shutdown()
					try await tasks.waitForAll()
				}
				// Explicit shutdown joins the proxy without changing the node's state.
				_ = try await node.ipv4Address()
			}
		} catch {
			do {
				try await loops.shutdownGracefully()
			} catch {
				Issue.record(error)
			}
			throw error
		}
		try await loops.shutdownGracefully()
	}

	static func connect(
		to address: SocketAddress,
		on loops: any EventLoopGroup
	) async throws(any Error) -> NIOAsyncChannel<ByteBuffer, ByteBuffer> {
		try await ClientBootstrap(group: loops)
			.channelOption(ChannelOptions.allowRemoteHalfClosure, value: true)
			.channelOption(ChannelOptions.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: 16_384))
			.channelOption(ChannelOptions.maxMessagesPerRead, value: 1)
			.connect(to: address) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel(
						wrappingChannelSynchronously: channel,
						configuration: .init(backPressureStrategy: .init(lowWatermark: 1, highWatermark: 2))
					)
				}
			}
	}

	static func request(
		protocol protocolKind: ProxyProtocol,
		credentials: ProxyCredentials,
		host: String,
		port: UInt16
	) -> ByteBuffer {
		if protocolKind == .httpConnect {
			let authority = "\(host.contains(":") ? "[\(host)]" : host):\(port)"
			return ByteBuffer(
				string:
					"CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\nProxy-Authorization: Basic \(credentials.basicToken)\r\n\r\n"
			)
		}
		var bytes = ByteBuffer(bytes: [5, 1, 2, 1, UInt8(credentials.username.utf8.count)])
		bytes.writeString(credentials.username)
		bytes.writeInteger(UInt8(credentials.password.utf8.count))
		bytes.writeString(credentials.password)
		bytes.writeBytes([5, 1, 0, 3, UInt8(host.utf8.count)])
		bytes.writeString(host)
		bytes.writeInteger(port)
		return bytes
	}
}
