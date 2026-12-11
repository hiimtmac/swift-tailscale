// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
@testable import DERPNative
import NIOCore
import NIOPosix
import NIOSSL
import Testing

@Suite("DERP TLS verification")
struct TLSVerificationTests {
	enum Scenario: CaseIterable, Sendable {
		case trusted, untrusted, wrongName, bodyFailure, stalledUpgrade
	}

	@Test(
		"TLS verifies trust and hostname, and scoped I/O closes on return or throw",
		arguments: Scenario.allCases
	)
	func verification(scenario: Scenario) async throws {
		let certificate = try NIOSSLCertificate(
			bytes: Array(TLSFixtures.certificate.utf8),
			format: .pem
		)
		let ca = try NIOSSLCertificate(bytes: Array(TLSFixtures.ca.utf8), format: .pem)
		let key = try NIOSSLPrivateKey(bytes: Array(TLSFixtures.privateKey.utf8), format: .pem)
		var config = TLSConfiguration.makeServerConfiguration(
			certificateChain: [.certificate(certificate)],
			privateKey: .privateKey(key)
		)
		config.shutdownTimeout = .nanoseconds(0)
		let context = try NIOSSLContext(configuration: config)
		let clock = DERPManualClock()
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: context))
					return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					do {
						let count = try await HTTPTransport.withConnection(
							to: address,
							serverName: scenario == .wrongName ? "wrong.localhost" : "localhost",
							trustRoots: scenario == .untrusted ? .default : .certificates([ca]),
							clock: clock,
							timeout: .seconds(5)
						) { input, output throws(ConnectionError) in
							do {
								var iterator = input.makeAsyncIterator()
								let greeting = try await iterator.next()
								#expect(greeting == ByteBuffer(bytes: [1, 2, 3]))
								if scenario == .bodyFailure { throw ConnectionError.unexpectedEOF }
								try await output.write(ByteBuffer(bytes: [4, 5, 6]))
								return greeting?.readableBytes ?? 0
							} catch let error as ConnectionError {
								throw error
							} catch {
								throw .io(String(describing: error))
							}
						}
						#expect(scenario == .trusted)
						#expect(count == 3)
					} catch {
						switch scenario {
						case .trusted: Issue.record("Trusted TLS failed: \(error)")
						case .bodyFailure: #expect(error as? ConnectionError == .unexpectedEOF)
						case .stalledUpgrade: #expect(error as? ConnectionError == .timedOut)
						case .untrusted, .wrongName:
							if case .io? = error as? ConnectionError {
							} else {
								Issue.record("Expected TLS verification failure: \(error)")
							}
						}
					}
				}
				var peers = inbound.makeAsyncIterator()
				let peer = try #require(try await peers.next())
				do {
					try await peer.executeThenClose { input, output async throws in
						var bytes = input.makeAsyncIterator()
						var request = ByteBuffer()
						while let part = try await bytes.next() {
							request.writeImmutableBuffer(part)
							if String(buffer: request).contains("\r\n\r\n") { break }
						}
						if scenario == .untrusted || scenario == .wrongName {
							#expect(request.readableBytes == 0)
							return
						}
						if scenario == .stalledUpgrade {
							#expect(await clock.waitForSleepers(1))
							await clock.advance(by: .seconds(5))
							#expect(try await bytes.next() == nil)
							return
						}
						#expect(String(buffer: request).hasPrefix("GET /derp HTTP/1.1\r\n"))
						var response = ByteBuffer(string: HTTPUpgradeTests.response)
						response.writeBytes([1, 2, 3])
						try await output.write(response)
						if scenario == .trusted {
							#expect(try await bytes.next() == ByteBuffer(bytes: [4, 5, 6]))
						}
						#expect(try await bytes.next() == nil)
					}
				} catch {
					#expect(scenario == .untrusted || scenario == .wrongName)
				}
				#expect(!peer.channel.isActive)
				try await group.waitForAll()
			}
		}
		#expect(await clock.pendingSleepCount == 0)
	}
}
