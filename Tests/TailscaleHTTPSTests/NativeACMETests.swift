// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import Crypto
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL
import PlatformFoundation
import SwiftASN1
@_spi(AdapterSupport) @testable import TailscaleHTTPS
import Testing
import X509

@Suite("ACME over native verified HTTPS", .timeLimit(.minutes(1)))
struct NativeACMETests {
	@Test(
		"full issuance over HTTPS; unknown roots and mismatched hostnames fail",
		arguments: ["trusted", "untrusted", "wrong-host"]
	)
	func network(mode: String) async throws(any Error) {
		let ca = try FixtureAuthority()
		let key = P256.Signing.PrivateKey()
		let leaf = try Certificate(
			version: .v3,
			serialNumber: .init(999),
			publicKey: .init(key.publicKey),
			notValidBefore: Date().addingTimeInterval(-60),
			notValidAfter: Date().addingTimeInterval(3600),
			issuer: ca.root.subject,
			subject: DistinguishedName { CommonName("localhost") },
			signatureAlgorithm: .ecdsaWithSHA256,
			extensions: Certificate.Extensions { SubjectAlternativeNames([.dnsName("localhost")]) },
			issuerPrivateKey: .init(ca.rootKey)
		)
		let certificate = try NIOSSLCertificate(bytes: Array(leaf.serializeAsPEM().pemString.utf8), format: .pem)
		let root = try NIOSSLCertificate(bytes: Array(ca.root.serializeAsPEM().pemString.utf8), format: .pem)
		var config = try TLSConfiguration.makeServerConfiguration(
			certificateChain: [.certificate(certificate)],
			privateKey: .privateKey(NIOSSLPrivateKey(bytes: Array(key.pemRepresentation.utf8), format: .pem))
		)
		config.shutdownTimeout = .nanoseconds(0)
		let tls = try NIOSSLContext(configuration: config)
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: tls))
					try channel.pipeline.syncOperations.configureHTTPServerPipeline()
					return try NIOAsyncChannel<HTTPServerRequestPart, HTTPServerResponsePart>(
						wrappingChannelSynchronously: channel
					)
				}
			}
		let port = try #require(listener.channel.localAddress?.port)
		let base = "https://\(mode == "wrong-host" ? "127.0.0.1" : "localhost"):\(port)"
		await ca.setBaseURL(base)
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Bool.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					for try await socket in inbound {
						do {
							try await socket.executeThenClose { inbound, outbound in
								var head: HTTPRequestHead?
								var body = ByteBuffer()
								for try await part in inbound {
									switch part {
									case .head(let value): head = value
									case .body(let bytes):
										#expect(body.readableBytes + bytes.readableBytes < 32 * 1024)
										body.writeImmutableBuffer(bytes)
									case .end:
										let head = try #require(head)
										let response = try await ca.request(
											url: base + head.uri,
											method: head.method,
											body: body.readableBytes == 0 ? nil : body
										)
										var headers = response.headers
										headers.add(name: "Content-Length", value: String(response.body.readableBytes))
										try await outbound.write(
											.head(
												.init(
													version: .http1_1,
													status: .init(statusCode: response.status),
													headers: headers
												)
											)
										)
										if response.body.readableBytes > 0 {
											try await outbound.write(.body(.byteBuffer(response.body)))
										}
										try await outbound.write(.end(nil))
										return
									}
								}
							}
						} catch {
							if mode == "trusted", !Task.isCancelled { throw error }
							// The negative cases close during TLS verification.
						}
					}
					return false
				}
				group.addTask {
					let clock = ContinuousClock()
					var session = ACMESession(clock: clock, accountKey: P256.Signing.PrivateKey(), now: { Date() }) {
						url,
						method,
						body throws(ManagedHTTPSError) in
						do {
							return try await CertificateHTTP.request(
								url: url,
								method: method,
								body: body,
								clock: clock,
								trustRoots: mode == "untrusted" ? .default : .certificates([root])
							)
						} catch {
							throw .transport
						}
					}
					do {
						let material = try await session.issue(
							name: "node.ts.net",
							directoryURL: base + "/directory",
							replacing: nil
						) { await ca.publish($0) }
						_ = try await material.validate(
							name: "node.ts.net",
							now: Date(),
							roots: .store(CertificateStore([ca.root]))
						)
						#expect(mode == "trusted")
						#expect(await ca.issued == 1)
					} catch {
						#expect(mode != "trusted")
						#expect((error as? ManagedHTTPSError) == .transport)
					}
					return true
				}
				let completed = try await group.next()
				#expect(completed == true)
				group.cancelAll()
			}
		}
	}
}
