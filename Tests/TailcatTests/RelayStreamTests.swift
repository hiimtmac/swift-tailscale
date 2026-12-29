// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior coverage for Go Tailcat e00cdde tailcat_test.go (TestTailcat,
// TestHalfClose, TestAllowClient, TestDisconnectClient, TestPeerKey) over an
// in-process relay; scripts/interop/live.py run tailcat covers the Go peers.

import CBOR
import Keys
import TailcatTestSupport
import Tailscale
import Testing

@testable import Tailcat

/// A server and client joined through one in-process relay, direct paths off.
struct RelayPair {
	let hub = RelayHub()
	let server: Server
	let client: Client
	/// The address the server reports once running, computed from its identity.
	let serverAddress: String

	static let region = RelayRegion(regionID: 900, nodes: [RelayNode(hostName: "relay.invalid")])

	init(
		usesPresharedKey: Bool = true,
		hybrid: Bool = false,
		allowClient: (@Sendable (String) async -> Bool)? = nil,
		clientIdentity: consuming Identity = Identity(),
		rendezvousTimeout: Duration = .seconds(10),
		directPaths: Bool = false,
		timeWaitSeconds: UInt16? = nil,
		networkMonitor: NetworkMonitorRun? = nil,
		address transform: (String) -> String = { $0 }
	) throws {
		let serverIdentity = Identity()
		serverAddress = serverIdentity.serverAddress(
			region: Self.region,
			usesPresharedKey: usesPresharedKey,
			hybrid: hybrid
		)
		var configuration = ServerConfiguration(
			relay: .custom(Self.region),
			usesPresharedKey: usesPresharedKey,
			usesHybridHandshake: hybrid,
			allowClient: allowClient
		)
		configuration.options.connectRelay = hub.connector(for: serverIdentity.publicKey)
		configuration.options.directPaths = directPaths
		if let timeWaitSeconds { configuration.options.tcpTimeWaitSeconds = timeWaitSeconds }
		configuration.options.networkMonitor = networkMonitor
		server = Server(configuration: configuration, identity: serverIdentity)
		var clientConfiguration = ClientConfiguration()
		clientConfiguration.options.connectRelay = hub.connector(for: clientIdentity.publicKey)
		clientConfiguration.options.directPaths = directPaths
		clientConfiguration.options.rendezvousTimeout = rendezvousTimeout
		clientConfiguration.options.networkMonitor = networkMonitor
		client = try Client(
			address: transform(serverAddress),
			configuration: clientConfiguration,
			identity: clientIdentity
		)
	}

	/// Runs both nodes around `body`, then shuts them down and joins them.
	func run<R: Sendable>(_ body: @Sendable (RelayPair) async throws -> R) async throws -> R {
		try await withThrowingTaskGroup(of: R?.self) { group in
			group.addTask {
				try await server.run()
				return nil
			}
			group.addTask {
				try await client.run()
				return nil
			}
			do {
				let result = try await body(self)
				await client.shutdown()
				await server.shutdown()
				try await group.waitForAll()
				return result
			} catch {
				group.cancelAll()
				throw error
			}
		}
	}
}

/// Fails `operation` if it has not finished within `limit`.
func withTimeLimit<R: Sendable>(
	_ limit: Duration,
	_ operation: @Sendable @escaping () async throws -> R
) async throws -> R {
	try await withThrowingTaskGroup(of: R?.self) { group in
		group.addTask { try await operation() }
		group.addTask {
			try await Task.sleep(for: limit)
			return nil
		}
		defer { group.cancelAll() }
		guard let result = try await group.next(), let result else { throw TimeLimitExceeded() }
		return result
	}
}

struct TimeLimitExceeded: Error {}

extension Identity {
	/// The address a server with this identity reports for a custom region,
	/// computed as the runtime does (Go's TailcatAddr).
	func serverAddress(
		region: RelayRegion,
		usesPresharedKey: Bool = true,
		hybrid: Bool = false
	) -> String {
		let key = usesPresharedKey ? presharedKey : .zero
		return ConnectionInfo(
			serverPublicKey: self.key.publicKey,
			serverDiscoPublicKey: self.key.privateKey.tailcatDiscoKey().publicKey,
			presharedKey: hybrid ? key.forHybrid : key,
			hybrid: hybrid,
			regions: [region.normalized()]
		).address.text
	}
}

func readAll(_ stream: borrowing Tailscale::TCPStream) async throws -> [UInt8] {
	try await readAll(stream.receiver)
}

func readAll(_ receiver: TCPStreamReceiver) async throws -> [UInt8] {
	var bytes: [UInt8] = []
	while let chunk = try await receiver.receive() {
		bytes += chunk
	}
	return bytes
}

@Suite("tailcat relay streams", .timeLimit(.minutes(2)))
struct RelayStreamTests {
	@Test("TestTailcat: client and server exchange bytes in both directions over DERP")
	func echo() async throws {
		let pair = try RelayPair()
		let reply = try await pair.run { pair in
			let ready = ListenerReadiness()
			return try await withThrowingTaskGroup(of: [UInt8]?.self) { group in
				group.addTask {
					defer { ready.signal() }
					try await pair.server.withTCPListener(port: 80) { listener in
						ready.signal()
						try await listener.withConnection { stream in
							let request = try await readAll(stream)
							try await stream.writeAll(Array("got: ".utf8) + request)
							try await stream.finishSending()
						}
					}
					return nil
				}
				await ready.wait()
				group.addTask {
					try await pair.client.withTCPConnection(port: 80) { stream in
						try await stream.writeAll(Array("hello".utf8))
						try await stream.finishSending()
						return try await readAll(stream)
					}
				}
				var reply: [UInt8] = []
				for try await result in group {
					if let result { reply = result }
				}
				return reply
			}
		}
		#expect(String(decoding: reply, as: UTF8.self) == "got: hello")
	}

	@Test("Meow ping is acknowledged and reports a relay round trip")
	func ping() async throws {
		let pair = try RelayPair()
		let keys = try await pair.run { pair in
			#expect(try await pair.server.address == pair.serverAddress)
			let latency = try await pair.client.ping()
			#expect(latency >= .zero)
			// A second ping after acknowledgment returns without waiting.
			_ = try await withTimeLimit(.milliseconds(500)) { try await pair.client.ping() }
			return await pair.server.clientPublicKeys
		}
		#expect(keys == [pair.client.publicKey])
	}

	@Test("Concurrent streams carry independent bytes without loss or duplication")
	func concurrentStreams() async throws {
		let pair = try RelayPair()
		let count = 4
		let size = 64 * 1024
		let results = try await pair.run { pair in
			let ready = ListenerReadiness()
			return try await withThrowingTaskGroup(of: [UInt8]?.self) { group in
				group.addTask {
					defer { ready.signal() }
					try await pair.server.withTCPListener(port: 7) { listener in
						ready.signal()
						let acceptor = listener.acceptor
						try await withThrowingTaskGroup(of: Void.self) { echoes in
							for _ in 0..<count {
								echoes.addTask {
									try await acceptor.withConnection { stream in
										let bytes = try await readAll(stream)
										try await stream.writeAll(bytes)
										try await stream.finishSending()
									}
								}
							}
							try await echoes.waitForAll()
						}
					}
					return nil
				}
				await ready.wait()
				for index in 0..<count {
					group.addTask {
						let payload = (0..<size).map { UInt8(truncatingIfNeeded: $0 * 7 + index) }
						let echoed = try await pair.client.withTCPConnection(port: 7) { stream in
							// Sibling tasks use the copyable halves; a borrowed stream cannot escape.
							let sender = stream.sender
							let receiver = stream.receiver
							return try await withThrowingTaskGroup(of: [UInt8]?.self) { halves in
								halves.addTask {
									try await sender.writeAll(payload)
									try await sender.finishSending()
									return nil
								}
								halves.addTask { try await readAll(receiver) }
								var received: [UInt8] = []
								for try await half in halves {
									if let half { received = half }
								}
								return received
							}
						}
						return echoed == payload ? [1] : [0]
					}
				}
				var results: [UInt8] = []
				for try await result in group {
					if let result { results += result }
				}
				return results
			}
		}
		#expect(results == [UInt8](repeating: 1, count: count))
	}

	@Test("TestHalfClose: a finished sending half keeps receiving", arguments: [false, true])
	func halfClose(drain: Bool) async throws {
		let pair = try RelayPair()
		let received = try await pair.run { pair in
			let ready = ListenerReadiness()
			return try await withThrowingTaskGroup(of: String?.self) { group in
				group.addTask {
					defer { ready.signal() }
					try await pair.server.withTCPListener(port: 9) { listener in
						ready.signal()
						try await listener.withConnection { stream in
							// Read to EOF first, then answer on the still-open half.
							let request = try await readAll(stream)
							try await stream.writeAll(Array("after EOF: \(request.count)".utf8))
							if drain {
								try await stream.finishSendingAndDrain(timeout: .seconds(5))
							} else {
								try await stream.finishSending()
							}
						}
					}
					return nil
				}
				await ready.wait()
				group.addTask {
					try await pair.client.withTCPConnection(port: 9) { stream in
						try await stream.writeAll([1, 2, 3])
						try await stream.finishSending()
						return try await String(decoding: readAll(stream), as: UTF8.self)
					}
				}
				var text = ""
				for try await result in group {
					if let result { text = result }
				}
				return text
			}
		}
		#expect(received == "after EOF: 3")
	}

	@Test("TestPeerKey: the server identifies the client of an accepted stream")
	func peerKey() async throws {
		let pair = try RelayPair()
		let key = try await pair.run { pair in
			let ready = ListenerReadiness()
			return try await withThrowingTaskGroup(of: String?.self) { group in
				group.addTask {
					defer { ready.signal() }
					return try await pair.server.withTCPListener(port: 80) { listener in
						ready.signal()
						return try await listener.withConnection { stream in
							await pair.server.clientPublicKey(for: stream.remoteEndpoint)
						}
					}
				}
				await ready.wait()
				group.addTask {
					try await pair.client.withTCPConnection(port: 80) { stream in
						_ = try await stream.receive()
					}
					return nil
				}
				var key: String?
				for try await result in group {
					if let result { key = result }
				}
				return key
			}
		}
		#expect(key == pair.client.publicKey)
	}

	@Test("UDP datagrams reach a server socket and its replies return")
	func udp() async throws {
		let pair = try RelayPair()
		let reply = try await pair.run { pair in
			try await withThrowingTaskGroup(of: [UInt8]?.self) { group in
				group.addTask {
					// UDP is lossy: answer every datagram until the client has a reply.
					try await pair.server.withUDPSocket(port: 53) { socket in
						while !Task.isCancelled {
							let datagram = try await socket.receive()
							try await socket.send(datagram.payload.reversed(), to: datagram.remote)
						}
					}
					return nil
				}
				let reply = try await pair.client.withUDPSocket(port: 4000) { socket in
					let server = SocketEndpoint(address: pair.client.serverAddress, port: 53)
					let sender = socket.sender
					// The first datagram may race the server's bind; resend until answered.
					return try await withThrowingTaskGroup(of: Void.self) { resends in
						resends.addTask {
							while !Task.isCancelled {
								try await sender.send([1, 2, 3], to: server)
								try await Task.sleep(for: .milliseconds(250))
							}
						}
						let reply = try await socket.receive()
						resends.cancelAll()
						return reply.payload
					}
				}
				group.cancelAll()
				return reply
			}
		}
		#expect(reply == [3, 2, 1])
	}
}

@Suite("tailcat endpoint advertisement", .timeLimit(.minutes(1)))
struct AdvertisementTests {
	static let discoMagic: [UInt8] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac]

	@Test("advertiseEndpoints: both sides send CallMeMaybe through DERP after the meow handshake")
	func callMeMaybeAfterRendezvous() async throws {
		let pair = try RelayPair(directPaths: true)
		let server = try NodePublicKey(text: pair.server.publicKey)
		let client = try NodePublicKey(text: pair.client.publicKey)
		let advertised = try await pair.run { pair in
			_ = try await pair.client.ping()
			let clock = ContinuousClock()
			let deadline = clock.now.advanced(by: .seconds(20))
			while clock.now < deadline {
				let disco = await pair.hub.forwarded.filter { $0.bytes.starts(with: Self.discoMagic) }
				let directions = Set(disco.map { "\($0.from == server ? "s" : "c")\($0.to == client ? "c" : "s")" })
				if directions.isSuperset(of: ["sc", "cs"]) { return true }
				try await Task.sleep(for: .milliseconds(100))
			}
			return false
		}
		#expect(advertised)
	}
}

@Suite("tailcat authorization", .timeLimit(.minutes(2)))
struct AuthorizationTests {
	@Test("TestAllowClient: a rejected client gets no acknowledgment and is asked again")
	func rejected() async throws {
		let asked = AskCounter()
		let pair = try RelayPair(
			allowClient: { key in
				await asked.record(key)
				return false
			},
			rendezvousTimeout: .seconds(3)
		)
		let outcome = try await pair.run { pair in
			do {
				_ = try await pair.client.ping()
				return "acknowledged"
			} catch {
				return "\(error)"
			}
		}
		#expect(outcome == "\(TailcatError.node(.timedOut))")
		#expect(await asked.keys.allSatisfy { $0 == pair.client.publicKey })
		#expect(await asked.keys.count >= 2)
	}

	@Test("TestAllowClient: an allowed client connects")
	func allowed() async throws {
		let clientIdentity = Identity()
		let allowedKey = clientIdentity.publicKey
		let pair = try RelayPair(allowClient: { $0 == allowedKey }, clientIdentity: clientIdentity)
		let keys = try await pair.run { pair in
			_ = try await pair.client.ping()
			return await pair.server.clientPublicKeys
		}
		#expect(keys == [allowedKey])
	}

	@Test("TestDisconnectClient: a disconnected client is forgotten")
	func disconnect() async throws {
		let pair = try RelayPair()
		let (connected, removed, again, after) = try await pair.run { pair in
			_ = try await pair.client.ping()
			let connected = await pair.server.clientPublicKeys
			let removed = await pair.server.disconnectClient(pair.client.publicKey)
			let again = await pair.server.disconnectClient(pair.client.publicKey)
			return await (connected, removed, again, pair.server.clientPublicKeys)
		}
		#expect(connected == [pair.client.publicKey])
		#expect(removed)
		#expect(!again)
		#expect(after.isEmpty)
	}

	@Test(
		"TestHybridTunnel: hybrid peers exchange bytes; a classic client with the same keys cannot",
		arguments: [true, false]
	)
	func hybridTunnel(usesPresharedKey: Bool) async throws {
		let pair = try RelayPair(usesPresharedKey: usesPresharedKey, hybrid: true)
		let parsed = try ConnectionInfo(parsing: Address(text: pair.serverAddress))
		#expect(parsed.hybrid && parsed.presharedKey.isZero == !usesPresharedKey)
		let reply = try await pair.run { pair in
			#expect(try await pair.server.address == pair.serverAddress)
			let ready = ListenerReadiness()
			return try await withThrowingTaskGroup(of: [UInt8]?.self) { group in
				group.addTask {
					defer { ready.signal() }
					try await pair.server.withTCPListener(port: 80) { listener in
						ready.signal()
						try await listener.withConnection { stream in
							try await stream.writeAll(Array("hybrid hello".utf8))
							try await stream.finishSending()
						}
					}
					return nil
				}
				await ready.wait()
				group.addTask {
					try await pair.client.withTCPConnection(port: 80) { stream in try await readAll(stream) }
				}
				var reply: [UInt8] = []
				for try await result in group {
					if let result { reply = result }
				}
				return reply
			}
		}
		#expect(String(decoding: reply, as: UTF8.self) == "hybrid hello")

		// Go: classicInfo.Hybrid = false, keeping the (128-bit) key.
		let classic = try RelayPair(
			usesPresharedKey: usesPresharedKey,
			hybrid: true,
			address: { address in
				var info = try! ConnectionInfo(parsing: Address(text: address))
				info.hybrid = false
				return info.address.text
			}
		)
		let opened = try await classic.run { pair in
			// The pre-WireGuard discovery handshake still works.
			_ = try await pair.client.ping()
			return try? await withTimeLimit(.milliseconds(1500)) {
				try await pair.client.withTCPConnection(port: 80) { _ in true }
			}
		}
		#expect(opened == nil)
	}

	@Test("A client with the wrong pre-shared key cannot open a stream")
	func wrongPresharedKey() async throws {
		let pair = try RelayPair(address: { address in
			var info = try! ConnectionInfo(parsing: Address(text: address))
			info.presharedKey = .random()
			return info.address.text
		})
		let opened = try await pair.run { pair in
			// The meow handshake succeeds; WireGuard's IKpsk2 handshake cannot.
			_ = try await pair.client.ping()
			return try? await withTimeLimit(.seconds(5)) {
				try await pair.client.withTCPConnection(port: 80) { _ in true }
			}
		}
		#expect(opened == nil)
	}

	/// Addresses are untrusted: an embedded region ID outside DERP's `UInt32`
	/// range used to trap the client's relay lookup during rendezvous. Go's
	/// address form omits region IDs, so the hostile one is encoded by hand.
	@Test("A region ID outside DERP's range fails the rendezvous", arguments: [Int64(-2), Int64(1) << 33])
	func outOfRangeRegion(regionID: Int64) async throws {
		let pair = try RelayPair(
			rendezvousTimeout: .seconds(1),
			address: { address in
				let info = try! ConnectionInfo(parsing: Address(text: address))
				var encoder = CBOREncoder()
				encoder.map(count: 4)
				encoder.text("p")
				encoder.bytes(info.serverPublicKey.bytes)
				encoder.text("k")
				encoder.bytes(info.serverDiscoPublicKey.bytes)
				encoder.text("q")
				encoder.bytes(info.presharedKey.bytes.span)
				encoder.text("r")
				encoder.array(count: 1)
				encoder.map(count: 2)
				encoder.text("i")
				encoder.integer(regionID)
				encoder.text("N")
				encoder.array(count: 1)
				encoder.map(count: 1)
				encoder.text("h")
				encoder.text(RelayPair.region.nodes[0].hostName)
				let hostile = Address(text: Address.prefix + Base64URL.encode(encoder.bytes))
				#expect(try! ConnectionInfo(parsing: hostile).regions.map(\.regionID) == [regionID])
				return hostile.text
			}
		)
		await #expect(throws: (any Error).self) {
			try await pair.run { pair in _ = try await pair.client.ping() }
		}
	}

	@Test("A server without a pre-shared key serves addresses without one")
	func withoutPresharedKey() async throws {
		let pair = try RelayPair(usesPresharedKey: false)
		let info = try ConnectionInfo(parsing: Address(text: pair.serverAddress))
		#expect(info.presharedKey.isZero)
		let reply = try await pair.run { pair in
			let ready = ListenerReadiness()
			return try await withThrowingTaskGroup(of: [UInt8]?.self) { group in
				group.addTask {
					defer { ready.signal() }
					try await pair.server.withTCPListener(port: 80) { listener in
						ready.signal()
						try await listener.withConnection { stream in
							try await stream.writeAll([42])
							try await stream.finishSending()
						}
					}
					return nil
				}
				await ready.wait()
				group.addTask {
					try await pair.client.withTCPConnection(port: 80) { stream in try await readAll(stream) }
				}
				var reply: [UInt8] = []
				for try await result in group {
					if let result { reply = result }
				}
				return reply
			}
		}
		#expect(reply == [42])
	}

	@Test("TestClientRejectsLegacyAddr")
	func legacyAddress() throws {
		let legacy = ConnectionInfo(
			serverPublicKey: NodePrivateKey().publicKey,
			regions: [RelayPair.region]
		).address.text
		#expect(throws: TailcatError.legacyAddress) { try Client(address: legacy) }
		#expect(throws: TailcatError.invalidAddress) { try Client(address: "tcnot-an-address!") }
	}
}

actor AskCounter {
	private(set) var keys: [String] = []

	func record(_ key: String) {
		keys.append(key)
	}
}
