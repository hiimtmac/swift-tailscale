// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Live failure and path-change interop with pinned Go Tailcat e00cdde.
// scripts/interop/live.py run tailcat-recovery restarts the Go peer
// (Validation/Interop/TailcatReference/peer) and runs these tests with the
// environment GoInteropLiveTests documents.

import Keys
import PlatformFoundation
import Tailscale
import Testing

@testable import Tailcat

private let environment = ProcessInfo.processInfo.environment

/// Byte `index` of a counter stream: big-endian `UInt32(index / 4)`, so a lost,
/// duplicated or reordered segment changes every byte after it. The Go peer's
/// `counter` is the same function.
func counterByte(_ index: Int) -> UInt8 {
	UInt8(truncatingIfNeeded: UInt32(truncatingIfNeeded: index / 4) >> (8 * (3 - index % 4)))
}

/// Seconds with one decimal, as the Go peer prints them.
func tenths(_ seconds: Double) -> String {
	let tenths = Int((seconds * 10).rounded())
	return "\(tenths / 10).\(tenths % 10)"
}

/// Path samples taken during a transfer: the first sample and each change,
/// in seconds since the transfer started.
actor PathTimeline {
	private var start = ContinuousClock.now
	private(set) var changes: [(seconds: Double, direct: Bool)] = []

	var elapsed: Double {
		let duration = start.duration(to: .now)
		return Double(duration.components.seconds) + Double(duration.components.attoseconds) * 1e-18
	}

	/// Restarts the clock, when the observed transfer begins.
	func begin() {
		start = .now
		changes = []
	}

	func record(direct: Bool) {
		guard changes.last?.direct != direct else { return }
		changes.append((elapsed, direct))
	}

	var text: String {
		changes.map { "\($0.direct ? "direct" : "relay")@\(tenths($0.seconds))" }
			.joined(separator: " ")
	}

	/// Whether the path went direct, then relay, then direct again.
	var returnedToDirect: Bool {
		guard let first = changes.firstIndex(where: \.direct),
			let relay = changes[first...].firstIndex(where: { !$0.direct })
		else { return false }
		return changes[relay...].contains(where: \.direct)
	}
}

/// Counts connections a server handled, for the restart runs.
actor ConnectionLog {
	private(set) var accepted = 0
	private(set) var completed = 0

	func accept() { accepted += 1 }
	func complete() { completed += 1 }
}

@Suite("Go Tailcat live recovery", .timeLimit(.minutes(5)))
struct GoRecoveryLiveTests {
	static var mode: String? { environment["SWIFT_TAILCAT_INTEROP_MODE"] }
	static var directory: String? { environment["SWIFT_TAILCAT_INTEROP_DIR"] }

	/// The gate closes this long into a path-change transfer and reopens later;
	/// the Go and Swift paths each need 6.5 seconds without pongs to fall back.
	static let gateClose = 8.0
	static let gateOpen = 22.0
	static let transferSeconds = 36.0

	static func exists(_ file: String) -> Bool {
		FileManager.default.fileExists(atPath: (directory ?? "") + "/" + file)
	}

	static func touch(_ file: String, _ contents: String = "") throws {
		let directory = try #require(directory)
		try contents.write(to: URL(filePath: directory + "/" + file + ".tmp"), atomically: true, encoding: .utf8)
		_ = try? FileManager.default.removeItem(atPath: directory + "/" + file)
		try FileManager.default.moveItem(atPath: directory + "/" + file + ".tmp", toPath: directory + "/" + file)
	}

	static func wait(for file: String, _ limit: Duration) async -> Bool {
		await GoInteropLiveTests.eventually(limit) { exists(file) }
	}

	static func seconds(_ duration: Duration) -> Double {
		Double(duration.components.seconds) + Double(duration.components.attoseconds) * 1e-18
	}

	static func client(gate: DirectPathGate? = nil) throws -> Client {
		let directory = try #require(directory)
		let address = try String(contentsOf: URL(filePath: directory + "/go-address"), encoding: .utf8)
		var configuration = ClientConfiguration()
		configuration.options = GoInteropLiveTests.options(directory: directory)
		configuration.options.directPathGate = gate
		return try Client(address: address, configuration: configuration)
	}

	static func server(gate: DirectPathGate? = nil) throws -> Server {
		let directory = try #require(directory)
		var configuration = try ServerConfiguration(relay: .custom(GoInteropLiveTests.region()))
		configuration.options = GoInteropLiveTests.options(directory: directory)
		configuration.options.directPathGate = gate
		return Server(configuration: configuration)
	}

	static func exchange(_ client: Client, _ payload: String) async throws -> String {
		try await client.withTCPConnection(port: 80) { stream in
			try await stream.writeAll(Array(payload.utf8))
			try await stream.finishSending()
			return try await String(decoding: readAll(stream), as: UTF8.self)
		}
	}

	/// Echoes every byte, then half-closes, like the Go peer's port 81.
	static func echo(_ stream: borrowing Tailscale::TCPStream) async throws {
		while let chunk = try await stream.receive() {
			try await stream.writeAll(chunk)
		}
		try await stream.finishSending()
	}

	/// Port 80 answers like the Go peer; port 81 echoes. Four accept loops serve
	/// connections concurrently, so a dead client's stalled connection does not
	/// block a restarted one, until the server shuts down.
	static func serve(_ server: Server, log: ConnectionLog) async {
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				_ = try? await server.withTCPListener(port: 80) { listener in
					while true {
						try await listener.withConnection { stream in
							let request = try await String(decoding: readAll(stream), as: UTF8.self)
							try await stream.writeAll(Array("swift got: \(request)".utf8))
							try await stream.finishSending()
						}
					}
				}
			}
			group.addTask {
				_ = try? await server.withTCPListener(port: 81) { listener in
					let acceptor = listener.acceptor
					try await withThrowingTaskGroup(of: Void.self) { loops in
						for _ in 0..<4 {
							loops.addTask {
								while true {
									try await acceptor.withConnection { stream in
										await log.accept()
										try await echo(stream)
										await log.complete()
									}
								}
							}
						}
						try await loops.waitForAll()
					}
				}
			}
		}
	}

	/// Sends a paced counter stream for `transferSeconds` while checking the
	/// echo; returns the bytes sent and the stalls (gaps over a second).
	static func counterStream(
		_ stream: borrowing Tailscale::TCPStream,
		timeline: PathTimeline
	) async throws -> (sent: Int, received: Int, stalls: [String]) {
		let sender = stream.sender
		let receiver = stream.receiver
		enum Half {
			case sent(Int)
			case received(Int, stalls: [String])
		}
		return try await withThrowingTaskGroup(of: Half.self) { group in
			group.addTask {
				let clock = ContinuousClock()
				var next = clock.now
				let end = next.advanced(by: .seconds(transferSeconds))
				var sent = 0
				var chunk = [UInt8](repeating: 0, count: 16 << 10)
				while clock.now < end {
					for index in chunk.indices { chunk[index] = counterByte(sent + index) }
					try await sender.writeAll(chunk)
					sent += chunk.count
					next = next.advanced(by: .milliseconds(20))
					try await clock.sleep(until: next, tolerance: .zero)
				}
				try await sender.finishSending()
				return .sent(sent)
			}
			group.addTask {
				var received = 0
				var stalls: [String] = []
				var last = ContinuousClock.now
				while let chunk = try await receiver.receive() {
					let gap = Self.seconds(last.duration(to: .now))
					if gap > 1 { await stalls.append("\(tenths(gap))s@\(tenths(timeline.elapsed))") }
					last = .now
					for (offset, byte) in chunk.enumerated() where byte != counterByte(received + offset) {
						Issue.record("byte \(received + offset): \(byte), expected \(counterByte(received + offset))")
						throw CancellationError()
					}
					received += chunk.count
				}
				return .received(received, stalls: stalls)
			}
			var result = (sent: 0, received: 0, stalls: [String]())
			while let half = try await group.next() {
				switch half {
				case .sent(let count): result.sent = count
				case .received(let count, let stalls): (result.received, result.stalls) = (count, stalls)
				}
			}
			return result
		}
	}

	/// With `SWIFT_TAILCAT_OUTAGE=kernel` the script drops UDP in the kernel on
	/// the same schedule, for Go and Swift alike, and the gate stays open.
	static var kernelOutage: Bool { environment["SWIFT_TAILCAT_OUTAGE"] == "kernel" }

	/// Samples the path every 250 ms and drives the gate on the fixed schedule,
	/// after marking the transfer's start for a kernel outage.
	static func observe(
		gate: DirectPathGate,
		timeline: PathTimeline,
		direct: @escaping @Sendable () async -> Bool
	) async {
		await timeline.begin()
		try? touch("transfer-started")
		while !Task.isCancelled {
			await timeline.record(direct: direct())
			let elapsed = await timeline.elapsed
			gate.set(open: kernelOutage || elapsed < gateClose || elapsed >= gateOpen)
			try? await Task.sleep(for: .milliseconds(250))
		}
	}

	@Test(
		"A running Swift client recovers when the Go server restarts with its identity",
		.enabled(if: mode == "swift-client-restart")
	)
	func clientAcrossServerRestart() async throws {
		let client = try Self.client()
		let (first, second, recovery) = try await withThrowingTaskGroup(of: (String, String, Double)?.self) {
			group in
			group.addTask {
				try await client.run()
				return nil
			}
			let first = try await Self.exchange(client, "before")
			try Self.touch("swift-ready")
			#expect(await Self.wait(for: "go-restarted", .seconds(60)))
			let start = ContinuousClock.now
			// Go clients meow only on first use; after a restart the application
			// pings, which readmits it, as in Go's session baseline.
			_ = try await client.ping()
			let second = try await Self.exchange(client, "after")
			let recovery = Self.seconds(start.duration(to: .now))
			await client.shutdown()
			try await group.waitForAll()
			return (first, second, recovery)
		}
		try Self.touch(
			"swift-client-result",
			"first=\(first)\nsecond=\(second)\nrecovery=\(tenths(recovery))\n"
		)
		#expect(first == "go got: before")
		#expect(second == "go got: after")
	}

	@Test(
		"A Swift server serves a Go client restarted with the same key",
		.enabled(if: mode == "swift-server-restart")
	)
	func serverAcrossClientRestart() async throws {
		let server = try Self.server()
		let log = ConnectionLog()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await server.run() }
			try await Self.touch("swift-address", server.address)
			group.addTask { await Self.serve(server, log: log) }
			#expect(await Self.wait(for: "go-client-done", .seconds(240)))
			await server.shutdown()
			try await group.waitForAll()
		}
		let clients = await server.clientPublicKeys.count
		try await Self.touch(
			"swift-server-result",
			"accepted=\(log.accepted)\ncompleted=\(log.completed)\nclients=\(clients)\n"
		)
	}

	@Test(
		"A Swift client's transfer to Go survives direct to relay and back",
		.enabled(if: mode == "swift-client-path")
	)
	func clientPathChange() async throws {
		let gate = DirectPathGate()
		let client = try Self.client(gate: gate)
		let directory = try #require(Self.directory)
		let address = try String(contentsOf: URL(filePath: directory + "/go-address"), encoding: .utf8)
		let server = try NodePublicKey(
			text: ConnectionInfo(parsing: Address(text: address)).serverPublicKey.description
		)
		let timeline = PathTimeline()
		let result = try await withThrowingTaskGroup(of: (sent: Int, received: Int, stalls: [String])?.self) {
			group in
			group.addTask {
				try await client.run()
				return nil
			}
			// Start on a direct path, so the gate's closing is a real change.
			_ = try await Self.exchange(client, "warmup")
			#expect(
				await GoInteropLiveTests.eventually(.seconds(20)) { await client.runtime.usesDirectPath(to: server) }
			)
			let result = try await client.withTCPConnection(port: 81) { stream in
				try await withThrowingTaskGroup(of: (sent: Int, received: Int, stalls: [String])?.self) { inner in
					inner.addTask {
						await Self.observe(gate: gate, timeline: timeline) {
							await client.runtime.usesDirectPath(to: server)
						}
						return nil
					}
					let result = try await Self.counterStream(stream, timeline: timeline)
					inner.cancelAll()
					return result
				}
			}
			await client.shutdown()
			try await group.waitForAll()
			return result
		}
		let (sent, received, stalls) = result
		try await Self.touch(
			"swift-client-result",
			"bytes=\(sent)\nverified=\(received)\npath=\(timeline.text)\nstalls=\(stalls)\n"
		)
		#expect(sent > 0 && received == sent)
		#expect(await timeline.returnedToDirect)
	}

	@Test(
		"A Go client's transfer to a Swift server survives direct to relay and back",
		.enabled(if: mode == "swift-server-path")
	)
	func serverPathChange() async throws {
		let gate = DirectPathGate()
		let server = try Self.server(gate: gate)
		let log = ConnectionLog()
		let timeline = PathTimeline()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await server.run() }
			try await Self.touch("swift-address", server.address)
			group.addTask { await Self.serve(server, log: log) }
			// The schedule starts with the Go client's stream.
			#expect(await GoInteropLiveTests.eventually(.seconds(60)) { await log.accepted > 0 })
			let client = try #require(await server.runtime.clientKeys.first)
			group.addTask {
				await Self.observe(gate: gate, timeline: timeline) {
					await server.runtime.usesDirectPath(to: client)
				}
			}
			#expect(await Self.wait(for: "go-client-done", .seconds(180)))
			await server.shutdown()
			// Ends the path observer; the server and listeners have already returned.
			group.cancelAll()
			try await group.waitForAll()
		}
		try await Self.touch(
			"swift-server-result",
			"completed=\(log.completed)\npath=\(timeline.text)\n"
		)
		#expect(await log.completed == 1)
		#expect(await timeline.returnedToDirect)
	}
}
