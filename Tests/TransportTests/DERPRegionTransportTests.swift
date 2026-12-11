// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_derp::dial server selection and Go HTTP/TLS policy.
import Control
import Crypto
import DERP
@testable import DERPNative
import NIOCore
import NIOPosix
import NIOSSL
import Testing
@testable import TransportNative

@testable import Transport

@Suite("DERP region transport", .timeLimit(.minutes(1)))
struct DERPRegionTransportTests {
	enum Mode: CaseIterable, Sendable {
		case trusted, wrongName, untrusted, statusFailure, cancelled, ipIdentity, wrongIP, invalidSNI,
			tlsCancelled, pinned, wrongPin, pinnedWrongName

		/// D16: a `sha256-raw:` certificate name, verified without the trust roots.
		var pinned: Bool { self == .pinned || self == .wrongPin || self == .pinnedWrongName }
	}

	@Test(
		"TLS verification, server selection, requested authority, and cancellation",
		arguments: Mode.allCases
	)
	func connection(mode: Mode) async throws {
		let ipMode = mode == .ipIdentity || mode == .wrongIP
		let succeeds = mode == .trusted || mode == .ipIdentity || mode == .pinned
		let ca = try NIOSSLCertificate(
			bytes: Array((ipMode ? LatencyIPTLSFixtures.ca : LatencyTLSFixtures.ca).utf8),
			format: .pem
		)
		let certificate = try NIOSSLCertificate(
			bytes: Array(
				(ipMode ? LatencyIPTLSFixtures.certificate : LatencyTLSFixtures.certificate).utf8
			),
			format: .pem
		)
		let key = try NIOSSLPrivateKey(
			bytes: Array((ipMode ? LatencyIPTLSFixtures.privateKey : LatencyTLSFixtures.privateKey).utf8),
			format: .pem
		)
		var tls = TLSConfiguration.makeServerConfiguration(
			certificateChain: [.certificate(certificate)],
			privateKey: .privateKey(key)
		)
		tls.shutdownTimeout = .nanoseconds(0)
		let context = try NIOSSLContext(configuration: tls)
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					if mode != .tlsCancelled {
						try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: context))
					}
					return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		var server = DerpServer()
		server.hostname = "relay.example"
		server.certName = mode == .wrongName ? "wrong.localhost" : "localhost"
		if mode == .invalidSNI { server.certName = String(repeating: "a", count: 256) }
		if ipMode { server.certName = mode == .ipIdentity ? "127.0.0.2" : "127.0.0.1" }
		if mode.pinned {
			let digest = try PinnedCertificate.hex(SHA256.hash(data: certificate.toDERBytes()))
			server.certName = "sha256-raw:" + (mode == .wrongPin ? String(repeating: "0", count: 64) : digest)
			// The pinned certificate must still be valid for the hostname, as in Go.
			server.hostname = mode == .pinnedWrongName ? "relay.example" : "localhost"
		}
		server.ipv4 = try .fixed(IPAddressText("127.0.0.1"))
		server.ipv6 = .disabled
		server.derpPort = UInt16(address.port!)
		var stun = server
		stun.stunOnly = true
		var disabled = server
		disabled.ipv4 = .disabled
		// A refused TCP connection: Darwin's loopback holds only 127.0.0.1, so a
		// connection to 127.0.0.2 waits out the suite limit instead of failing.
		// The refused port stays held by a connected socket that is bound without
		// SO_REUSEADDR and never listens. A port released before the dial could be
		// bound by a parallel fixture whose silent listener holds this unbounded
		// dial past the suite limit.
		let holder = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0).get()
		let closed = try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(to: SocketAddress(ipAddress: "127.0.0.1", port: 0))
			.connect(to: try #require(holder.localAddress)).get()
		defer {
			closed.close(promise: nil)
			holder.close(promise: nil)
		}
		let closedPort = try #require(closed.localAddress?.port)
		var unreachable = server
		unreachable.derpPort = UInt16(closedPort)
		var region = DerpRegion()
		region.nodes = [stun, disabled, unreachable, server, server]
		let target = region
		let (requests, request) = AsyncStream<String>.makeStream()
		let (accepted, accept) = AsyncStream<Void>.makeStream()
		let observed = RegionTransportObservation()
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					for try await socket in inbound {
						await observed.accepted()
						// Serial serving suffices: only one TCP selection is allowed here.
						do {
							try await socket.executeThenClose { input, output async throws in
								accept.yield(())
								var buffer = ""
								for try await bytes in input {
									if mode == .tlsCancelled {
										request.yield("TLS started")
										continue
									}
									buffer += String(buffer: bytes)
									if buffer.hasSuffix("\r\n\r\n") {
										request.yield(buffer)
										buffer = ""
										if mode != .cancelled {
											let status =
												mode == .statusFailure ? "403 Forbidden" : "101 Switching Protocols"
											try await output.write(ByteBuffer(string: "HTTP/1.1 \(status)\r\n\r\nabc"))
										}
									}
								}
							}
						} catch {}
					}
				}
				group.addTask {
					do {
						try await DERPRegionTransport.withConnection(
							region: target,
							trustRoots: mode == .untrusted || mode.pinned ? .default : .certificates([ca])
						) { socket throws(ConnectionError) in
							do {
								try await socket.executeThenClose { input, _ in
									var iterator = input.makeAsyncIterator()
									let bytes = try await iterator.next()
									#expect(bytes.map { String(buffer: $0) } == "abc")
									await observed.connected()
								}
							} catch {
								throw .io(String(describing: error))
							}
						}
						#expect(succeeds)
					} catch {
						#expect(!succeeds)
					}
				}
				// A constructor failure can close the client before the accept task
				// runs. Do not cancel that task until its socket has a scoped owner.
				var acceptance = accepted.makeAsyncIterator()
				#expect(await acceptance.next() != nil)
				if mode == .cancelled || mode == .tlsCancelled {
					var iterator = requests.makeAsyncIterator()
					let text = await iterator.next()
					if mode == .tlsCancelled {
						#expect(text == "TLS started")
					} else {
						#expect(text?.contains("Host: relay.example:\(address.port!)\r\n") == true)
					}
					group.cancelAll()
				} else {
					_ = try await group.next()
				}
			}
		}
		#expect(await observed.accepts == 1)
		#expect(await observed.connections == (succeeds ? 1 : 0))
	}
}

private actor RegionTransportObservation {
	var accepts = 0
	var connections = 0

	func accepted() {
		accepts += 1
	}

	func connected() {
		connections += 1
	}
}
