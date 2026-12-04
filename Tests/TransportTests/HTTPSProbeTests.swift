// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOPosix
import NIOSSL
import Testing
@testable import TransportNative

@testable import Transport

@Suite("HTTPS latency transport", .timeLimit(.minutes(1)))
struct HTTPSProbeTests {
	enum Verification: CaseIterable, Sendable {
		case trusted, untrusted, wrongName, invalidSNI, cancelled
	}

	@Test(
		"Verified TLS, ordered requests, status fallback, and closure",
		arguments: Verification.allCases
	)
	func localTLS(verification: Verification) async throws {
		let trusted = verification == .trusted
		let clock = NetworkManualClock()
		let ca = try NIOSSLCertificate(bytes: Array(LatencyTLSFixtures.ca.utf8), format: .pem)
		let certificate = try NIOSSLCertificate(
			bytes: Array(LatencyTLSFixtures.certificate.utf8),
			format: .pem
		)
		let key = try NIOSSLPrivateKey(bytes: Array(LatencyTLSFixtures.privateKey.utf8), format: .pem)
		var tls = TLSConfiguration.makeServerConfiguration(
			certificateChain: [.certificate(certificate)],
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
		if verification == .wrongName { server.certName = "wrong.localhost" }
		if verification == .invalidSNI { server.certName = String(repeating: "a", count: 256) }
		server.ipv4 = try .fixed(IPAddressText("127.0.0.1"))
		server.ipv6 = .disabled
		server.derpPort = UInt16(address.port!)
		let target = server
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let result = await HTTPSProbe.measure(
						server: target,
						configuration: .init(sampleCount: 2),
						clock: clock,
						trustRoots: verification == .untrusted ? .default : .certificates([ca])
					)
					#expect((result != nil) == trusted)
					if let result {
						#expect(result.remote == address)
						#expect(result.latency == .milliseconds(7))
					}
				}
				var accepted = inbound.makeAsyncIterator()
				let peer = try #require(try await accepted.next())
				// A large pre-request interval cannot appear in the sample.
				await clock.advance(by: .seconds(5))
				var requests = 0
				do {
					try await peer.executeThenClose { input, output async throws in
						var buffer = ""
						for try await bytes in input {
							buffer += String(buffer: bytes)
							if buffer.hasSuffix("\r\n\r\n") {
								#expect(buffer.hasPrefix("GET /derp/latency-check HTTP/1.1\r\n"))
								#expect(buffer.lowercased().contains("host: localhost\r\n"))
								requests += 1
								if verification == .cancelled {
									group.cancelAll()
									continue
								}
								await clock.advance(by: .milliseconds(7))
								let status = requests == 1 ? "503 Unavailable" : "200 OK"
								try await output.write(
									ByteBuffer(
										string:
											"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 \(status)\r\nContent-Length: 4\r\n\r\nbody"
									)
								)
								buffer = ""
							}
						}
					}
				} catch {
					#expect(!trusted)
				}
				#expect(requests == (trusted ? 3 : verification == .cancelled ? 1 : 0))
				#expect(!peer.channel.isActive)
				try await group.waitForAll()
			}
		}
	}

	@Test("A cancelled TLS handshake closes its socket")
	func cancellation() async throws {
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		var server = DerpServer()
		server.hostname = "localhost"
		server.ipv4 = try .fixed(IPAddressText("127.0.0.1"))
		server.ipv6 = .disabled
		server.derpPort = UInt16(address.port!)
		let target = server
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					#expect(await HTTPSProbe.measure(server: target, clock: ContinuousClock()) == nil)
				}
				var accepted = inbound.makeAsyncIterator()
				let peer = try #require(try await accepted.next())
				try await peer.executeThenClose { input, _ async throws in
					var bytes = input.makeAsyncIterator()
					#expect(try await bytes.next() != nil)
					group.cancelAll()
					#expect(try await bytes.next() == nil)
				}
				try await group.waitForAll()
			}
		}
	}
}
