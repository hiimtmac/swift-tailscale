// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOPosix
import NIOSSL
import Testing
import Transport
@testable import TransportNative

@Suite("HTTPS probe IP certificate identity", .timeLimit(.minutes(1)))
struct HTTPSProbeIPIdentityTests {
	@Test(
		"IP SAN must match the configured identity, even when TCP uses another address",
		arguments: ["127.0.0.2", "::1", "127.0.0.1", "untrusted"]
	)
	func identity(_ identity: String) async throws {
		let ca = try NIOSSLCertificate(bytes: Array(LatencyIPTLSFixtures.ca.utf8), format: .pem)
		let cert = try NIOSSLCertificate(
			bytes: Array(LatencyIPTLSFixtures.certificate.utf8),
			format: .pem
		)
		let key = try NIOSSLPrivateKey(bytes: Array(LatencyIPTLSFixtures.privateKey.utf8), format: .pem)
		var tls = TLSConfiguration.makeServerConfiguration(
			certificateChain: [.certificate(cert)],
			privateKey: .privateKey(key)
		)
		tls.shutdownTimeout = .nanoseconds(0)
		let context = try NIOSSLContext(configuration: tls)
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: context))
					return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		var server = DerpServer()
		server.hostname = "localhost"
		server.certName = identity == "untrusted" ? "127.0.0.2" : identity
		server.ipv4 = try .fixed(IPAddressText("127.0.0.1"))
		server.ipv6 = .disabled
		server.derpPort = UInt16(address.port!)
		let target = server
		let succeeds = identity == "127.0.0.2" || identity == "::1"
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let result = await HTTPSProbe.measure(
						server: target,
						configuration: .init(warmupCount: 0),
						clock: ContinuousClock(),
						trustRoots: identity == "untrusted" ? .default : .certificates([ca])
					)
					#expect((result != nil) == succeeds)
				}
				var accepted = inbound.makeAsyncIterator()
				let peer = try #require(try await accepted.next())
				var requested = false
				do {
					try await peer.executeThenClose { input, output async throws in
						var request = ""
						for try await bytes in input {
							request += String(buffer: bytes)
							if request.hasSuffix("\r\n\r\n") {
								requested = true
								try await output.write(
									ByteBuffer(string: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
								)
							}
						}
					}
				} catch {
					#expect(!succeeds)
				}
				#expect(requested == succeeds)
				try await group.waitForAll()
			}
		}
	}
}
