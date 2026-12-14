// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Shutdown, relay-loss and restart coverage for Go Tailcat e00cdde
// (TestServerCloseClosesActiveConnections; Client.Ping resending a meow after
// acknowledgment) over an in-process relay.

import Keys
import Synchronization
import TailcatTestSupport
import Tailscale
import Testing

@testable import Tailcat

/// One echo round trip on `port`: the server answers `got: ` and the request.
func echo(
	_ server: Server,
	_ client: Client,
	port: UInt16,
	request: String
) async throws -> String {
	let ready = ListenerReadiness()
	return try await withThrowingTaskGroup(of: [UInt8]?.self) { group in
		group.addTask {
			defer { ready.signal() }
			try await server.withTCPListener(port: port) { listener in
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
			try await client.withTCPConnection(port: port) { stream in
				try await stream.writeAll(Array(request.utf8))
				try await stream.finishSending()
				return try await readAll(stream)
			}
		}
		var reply: [UInt8] = []
		for try await result in group {
			if let result { reply = result }
		}
		return String(decoding: reply, as: UTF8.self)
	}
}

@Suite("tailcat lifecycle", .timeLimit(.minutes(2)))
struct LifecycleTests {
	@Test("TestServerCloseClosesActiveConnections: shutdown ends a handler blocked reading")
	func shutdownEndsActiveStreams() async throws {
		let pair = try RelayPair()
		let (accepted, acceptedSignal) = AsyncStream<Void>.makeStream()
		let ready = ListenerReadiness()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await pair.server.run() }
			group.addTask { try await pair.client.run() }
			group.addTask {
				defer { ready.signal() }
				// The handler outcome does not matter, only that shutdown ends it.
				_ = try? await pair.server.withTCPListener(port: 80) { listener in
					ready.signal()
					try await listener.withConnection { stream in
						acceptedSignal.yield()
						_ = try await stream.receive()
					}
				}
			}
			await ready.wait()
			group.addTask {
				_ = try? await pair.client.withTCPConnection(port: 80) { stream in
					_ = try await stream.receive()
				}
			}
			// Stop the server once the handler is reading.
			try await withTimeLimit(.seconds(30)) {
				for await _ in accepted { break }
			}
			let elapsed = try await ContinuousClock().measure {
				await pair.server.shutdown()
				await pair.client.shutdown()
				try await group.waitForAll()
			}
			#expect(elapsed < .seconds(5))
		}
	}

	@Test("Shutdown before run wakes callers already waiting for startup and refuses later ones")
	func shutdownBeforeRun() async throws {
		let pair = try RelayPair()
		let runtime = await pair.server.runtime
		let outcomes = try await withThrowingTaskGroup(of: NodeError?.self) { group in
			for _ in 0..<2 {
				group.addTask {
					do throws(NodeError) {
						try await runtime.waitUntilRunning()
						return nil
					} catch {
						return error
					}
				}
			}
			// A third waiter that is cancelled removes only its own registration.
			try await withThrowingTaskGroup(of: Void.self) { cancelled in
				cancelled.addTask { try? await runtime.waitUntilRunning() }
				try await withTimeLimit(.seconds(30)) {
					while await runtime.phaseWaiterCount < 3 { try await Task.sleep(for: .milliseconds(1)) }
				}
				cancelled.cancelAll()
				try await cancelled.waitForAll()
			}
			#expect(await runtime.phaseWaiterCount == 2)
			await runtime.shutdown()
			await runtime.shutdown()
			var outcomes: [NodeError?] = []
			for try await outcome in group { outcomes.append(outcome) }
			return outcomes
		}
		#expect(outcomes.count == 2 && outcomes.allSatisfy { $0 == .stopped })
		await #expect(throws: NodeError.stopped) { try await runtime.waitUntilRunning() }
		#expect(await runtime.phaseWaiterCount == 0)
	}

	@Test("Streams resume after the relay drops both nodes")
	func relayRestart() async throws {
		let pair = try RelayPair()
		let replies = try await pair.run { pair in
			let first = try await echo(pair.server, pair.client, port: 80, request: "before")
			let before = await pair.hub.connections
			await pair.hub.dropAll()
			let second = try await withTimeLimit(.seconds(60)) {
				try await echo(pair.server, pair.client, port: 81, request: "after")
			}
			// Both nodes came back through their connectors.
			#expect(await pair.hub.connections >= before + 2)
			#expect(await pair.hub.connectedKeys.count == 2)
			return [first, second]
		}
		#expect(replies == ["got: before", "got: after"])
	}

	@Test("A server restarted with its saved identity serves its address and readmits a running client")
	func serverRestart() async throws {
		let hub = RelayHub()
		let identity = Identity()
		let address = identity.serverAddress(region: RelayPair.region)
		var configuration = ServerConfiguration(relay: .custom(RelayPair.region))
		configuration.options.connectRelay = hub.connector(for: identity.publicKey)
		configuration.options.directPaths = false
		func client() throws -> Client {
			let identity = Identity()
			var configuration = ClientConfiguration()
			configuration.options.connectRelay = hub.connector(for: identity.publicKey)
			configuration.options.directPaths = false
			return try Client(address: address, configuration: configuration, identity: identity)
		}
		let early = try client()
		let late = try client()
		let first = Server(configuration: configuration, identity: identity.copy())
		let second = Server(configuration: configuration, identity: identity.copy())

		let replies = try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await early.run() }
			group.addTask { try await late.run() }
			var replies: [String] = []
			try await withThrowingTaskGroup(of: Void.self) { serving in
				serving.addTask { try await first.run() }
				try await replies.append(echo(first, early, port: 80, request: "first"))
				await first.shutdown()
				try await serving.waitForAll()
			}
			try await withThrowingTaskGroup(of: Void.self) { serving in
				serving.addTask { try await second.run() }
				#expect(try await second.address == address)
				// As in Go, only a new meow makes the restarted server add a known
				// client; the relay drops it until the server reconnects, so retry.
				try await withTimeLimit(.seconds(10)) {
					while await second.clientPublicKeys.isEmpty {
						_ = try await early.ping()
						try await Task.sleep(for: .milliseconds(100))
					}
				}
				#expect(await second.clientPublicKeys == [early.publicKey])
				// The early client's tunnel session predates the restart. Its data
				// gets no reply, so after 15 s it starts a new handshake (W9); the
				// next TCP SYN retransmission then reaches the restarted server.
				let recovered = try await withTimeLimit(.seconds(60)) {
					try await echo(second, early, port: 80, request: "recovered")
				}
				replies.append(recovered)
				try await replies.append(echo(second, late, port: 80, request: "second"))
				await second.shutdown()
				try await serving.waitForAll()
			}
			await early.shutdown()
			await late.shutdown()
			try await group.waitForAll()
			return replies
		}
		#expect(replies == ["got: first", "got: recovered", "got: second"])
	}
}

extension LifecycleTests {
	@Test("Tailcat's netstack uses Go Tailcat's 5 s TIME-WAIT by default")
	func timeWaitSelection() {
		// NetstackTests.TCPTimeWaitTests covers the node's unchanged 10 s.
		#expect(RuntimeOptions().tcpTimeWaitSeconds == 5)
	}

	// Go Tailcat e99a945 (3f67a54) TestNetmonFallback: in a sandbox without
	// netlink the host network cannot be monitored; both nodes still run.
	@Test("TestNetmonFallback: both nodes run and connect when the host network cannot be monitored")
	func netmonFallback() async throws {
		let failed = Counter()
		let pair = try RelayPair(
			directPaths: true,
			networkMonitor: { _ in
				failed.increment()
				throw MonitorUnavailable()
			}
		)
		let reply = try await pair.run { pair in
			try await withTimeLimit(.seconds(30)) {
				try await echo(pair.server, pair.client, port: 80, request: "without netmon")
			}
		}
		#expect(reply == "got: without netmon")
		#expect(failed.value == 2)
	}

	// Go Tailcat e99a945 (430bfed) TestCloseWithManyTimeWaitEndpoints: the
	// server closes 600 connections first, more than the stack's 512-packet
	// output high water, then both nodes still shut down promptly. As in Go,
	// the test restores a long TIME-WAIT so none expires before shutdown, and a
	// dial whose SYN lands on a 4-tuple still in TIME-WAIT is retried.
	@Test("TestCloseWithManyTimeWaitEndpoints: shutdown is prompt with 600 server connections in TIME-WAIT")
	func closeWithManyTimeWaitEndpoints() async throws {
		let pair = try RelayPair(timeWaitSeconds: 60)
		let target = 600
		let completed = Counter()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await pair.server.run() }
			group.addTask { try await pair.client.run() }
			group.addTask {
				// Closing first puts the server's side in TIME-WAIT.
				_ = try? await pair.server.withTCPListener(port: 80) { listener in
					while !Task.isCancelled {
						try await listener.withConnection { stream in try await stream.finishSending() }
					}
				}
			}
			try await withTimeLimit(.seconds(60)) {
				try await withThrowingTaskGroup(of: Void.self) { dialers in
					for _ in 0..<32 {
						dialers.addTask {
							// The time limit cancels the dialers; a cancelled dial fails at once,
							// so the loop must stop rather than spin on `try?` failures.
							while completed.value < target && !Task.isCancelled {
								// Wait for the server's FIN so the server closed first.
								let finished = try? await withTimeLimit(.seconds(2)) {
									try await pair.client.withTCPConnection(port: 80) { stream in
										_ = try await readAll(stream)
										return true
									}
								}
								if finished == true { completed.increment() }
							}
						}
					}
					try await dialers.waitForAll()
				}
			}
			#expect(completed.value >= target)
			// The server's endpoints enter TIME-WAIT once they see the client's FIN.
			try await Task.sleep(for: .milliseconds(500))
			let elapsed = try await ContinuousClock().measure {
				_ = try await withTimeLimit(.seconds(10)) {
					await pair.server.shutdown()
					await pair.client.shutdown()
					return true
				}
			}
			#expect(elapsed < .seconds(10))
			group.cancelAll()
			try await group.waitForAll()
		}
	}
}

private struct MonitorUnavailable: Error {}

/// A shared completion count for concurrent dialers.
private final class Counter: Sendable {
	private let count = Atomic<Int>(0)
	var value: Int { count.load(ordering: .relaxed) }
	func increment() { count.add(1, ordering: .relaxed) }
}

extension Identity {
	/// A copy for restarting a server, as reloading a saved identity file gives.
	func copy() -> Identity {
		Identity(key: key.clone(), presharedKey: presharedKey, regions: regions, regionID: regionID)
	}
}
