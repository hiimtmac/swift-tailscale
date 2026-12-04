// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import NIOSSL
@_spi(AdapterSupport) import TailscaleHTTPS
@_spi(AdapterSupport) import TailscaleNIO
import Testing

/// Echoes over `withTLSConnection` on a loopback tailnet stream, checking that
/// the client verifies the managed certificate.
enum ManagedTLSConnectionProbe {
	static func verify(manager: ManagedCertificate, root: NIOSSLCertificate) async throws(any Error) {
		var configuration = TLSConfiguration.makeClientConfiguration()
		configuration.trustRoots = .certificates([root])
		let context = try NIOSSLContext(configuration: configuration)
		try await BridgeConnectionFixture.withPair { stream, loop in
			try await TCPChannelBridge().withTLSConnection(stream: stream, on: loop, certificate: manager) { channel in
				try await channel.executeThenClose { inbound, outbound in
					for try await bytes in inbound {
						try await outbound.write(bytes)
						return
					}
				}
			}
		} client: { stream in
			try await TCPChannelBridge().withChannel(
				stream: stream,
				on: MultiThreadedEventLoopGroup.singleton.next(),
				setup: { channel in
					channel.eventLoop.makeCompletedFuture {
						let drain = TLSShutdownDrain(eventLoop: channel.eventLoop)
						try channel.pipeline.syncOperations.addHandlers(
							drain,
							NIOSSLClientHandler(context: context, serverHostname: "node.ts.net"),
							TLSShutdownObserver(drain: drain)
						)
						return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
					}
				},
				body: { connection in
					try await connection.executeThenClose { inbound, outbound in
						try await outbound.write(ByteBuffer(string: "tailnet TLS"))
						var echoed = ""
						for try await bytes in inbound {
							echoed += String(decoding: bytes.readableBytesView, as: UTF8.self)
						}
						#expect(echoed == "tailnet TLS")
					}
				}
			)
		}
	}
}
