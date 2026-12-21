// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exit-node acceptance against pinned Go tailscaled exit nodes, run only by
// scripts/interop/live.py run exit-node. The harness owns the topology and
// verifies from outside that egress and DNS came from the selected exit and
// that the host resolver saw nothing; this suite drives the node and proxy.
import NIOCore
import NIOPosix
import NIOSSL
import PlatformFoundation
import Synchronization
import Testing

@_spi(AdapterSupport) @testable import Tailscale
@_spi(AdapterSupport) @testable import TailscaleProxy

@Suite("Exit-node acceptance with pinned Headscale and Go", .timeLimit(.minutes(10)))
struct ExitNodeAcceptanceTests {
	static let environment = ProcessInfo.processInfo.environment
	static let reporter = "egress.exit.test"
	/// Resolved only with no exit node selected; the harness allows only this
	/// name at the host resolver.
	static let offName = "off.exit.test"
	static let exitA = ["10.90.1.2", "fd90:1::2"]
	static let exitB = ["10.90.2.2", "fd90:2::2"]

	@Test(.enabled(if: environment["SWIFT_TAILSCALE_EXIT_NODE_DIR"] != nil))
	func acceptance() async throws {
		let fixture = try Fixture()
		let result = ResultLog()
		let identity = fixture.directory + "/workspace-1.json"
		try await fixture.withWorkspace("swift-ws1", identityFile: identity) { node in
			let candidates = try await fixture.waitForCandidates(node)
			let a = try #require(candidates["exit-a"])
			let b = try #require(candidates["exit-b"])

			// Off: IP literals have no route, and a name no DNS route covers goes
			// to the host resolver (the harness's trap, which denies it), as in Go.
			#expect(await node.exitNodeStatus.selection == .off)
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve(Self.offName) }
			#expect(try await fixture.httpRemote(node, host: "203.0.113.80", within: .seconds(3)) == nil)

			// Selected: names and both families leave through exit-a.
			try await node.updatePreferences { $0.exitNodeID = a }
			let route = try await fixture.waitForActive(node, a)
			#expect(route.nameResolution == .exitNode)
			try await result.set("ipv4", fixture.httpRemote(node, host: Self.reporter, family: .ipv4))
			#expect(result.get("ipv4") == Self.exitA[0])
			if route.ipv6 {
				try await result.set("ipv6", fixture.httpRemote(node, host: Self.reporter, family: .ipv6))
				#expect(result.get("ipv6") == Self.exitA[1])
			}
			// The path the traffic took, after the exchanges above settled it.
			switch try await node.currentPath(to: route.peer) {
			case .direct?: result.set("path", "direct")
			case .relay?: result.set("path", "relay")
			case nil: result.set("path", "none")
			}
			try await result.set("udp", fixture.udpRemote(node, to: IPAddress("203.0.113.80")))
			#expect(result.get("udp") == Self.exitA[0])
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("missing.exit.test") }
			// Tailnet names still resolve locally.
			_ = try await node.resolve("exit-b")
			for kind in ProxyProtocol.allCases {
				// The proxy dials the name, which has both families; the node races
				// them IPv6 first (Happy Eyeballs, as Go's dialer), so either of exit
				// A's addresses proves egress through it. Families are checked above.
				try await result.set("proxy-\(kind)", fixture.proxyRemote(node, protocol: kind))
				#expect(result.get("proxy-\(kind)").map(Self.exitA.contains) == true)
			}

			// A connection open across a switch stops receiving through the old exit.
			try await result.set("old-connection", fixture.liveSwitch(node, to: b))
			try await result.set("switched", fixture.httpRemote(node, host: Self.reporter, family: .ipv4))
			#expect(result.get("switched") == Self.exitB[0])
			try await node.updatePreferences { $0.exitNodeID = a }
			_ = try await fixture.waitForActive(node, a)

			// Fail closed: stopped (offline), route approval withdrawn.
			try await fixture.request("stop", "exit-a")
			try await fixture.waitFor(node, .unavailable(stableID: a, reason: .offline), within: .seconds(120))
			try await fixture.expectFailClosed(node, reason: .offline)
			try await fixture.request("start", "exit-a")
			_ = try await fixture.waitForActive(node, a, within: .seconds(120))
			try await fixture.request("withdraw", "exit-a")
			try await fixture.waitFor(node, .unavailable(stableID: a, reason: .notOffered), within: .seconds(60))
			try await fixture.expectFailClosed(node, reason: .notOffered)
			try await fixture.request("approve", "exit-a")
			_ = try await fixture.waitForActive(node, a, within: .seconds(60))
			// The restarted exit lost its WireGuard session; this node starts a new
			// handshake after unanswered data (W9, about 15 s, as wireguard-go does).
			let (recovered, seconds) = try await fixture.eventually(node, within: .seconds(90))
			result.set("recovered", recovered)
			result.set("recovery-seconds", seconds)
			#expect(recovered == Self.exitA[0])

			// Deselected: back to the host resolver for unrouted names and no internet route.
			try await node.updatePreferences { $0.exitNodeID = nil }
			#expect(await node.exitNodeStatus.selection == .off)
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve(Self.offName) }
			#expect(try await fixture.httpRemote(node, host: "203.0.113.80", within: .seconds(3)) == nil)
			try await node.updatePreferences { $0.exitNodeID = a }
			_ = try await fixture.waitForActive(node, a)
		}

		// Restart with the saved selection: pending until applied, then exit-a.
		let candidates = try await fixture.readCandidates()
		let saved = NodePreferences(exitNodeID: candidates["exit-a"])
		try await fixture.withWorkspace("swift-ws1", identityFile: identity, preferences: saved) { node in
			// A fresh runtime waits for its map, a path and a handshake with the exit.
			let (restart, seconds) = try await fixture.eventually(node, within: .seconds(60))
			result.set("restart", restart)
			result.set("restart-seconds", seconds)
			#expect(restart == Self.exitA[0])
			// Logout keeps the selection requested and fails public lookups closed.
			try await node.logout()
			guard case .pending = await node.exitNodeStatus.selection else {
				Issue.record("expected a pending selection after logout")
				return
			}
			#expect(try await fixture.httpRemote(node, host: Self.reporter, within: .seconds(3)) == nil)
		}

		// Two workspaces with different selections, at the same time.
		let first = NodePreferences(exitNodeID: candidates["exit-b"])
		let second = NodePreferences(exitNodeID: candidates["exit-a"])
		try await fixture.withWorkspace("swift-ws2", preferences: first) { one in
			try await fixture.withWorkspace("swift-ws3", preferences: second) { two in
				async let remoteOne = fixture.eventually(one, within: .seconds(60))
				async let remoteTwo = fixture.eventually(two, within: .seconds(60))
				let (b, bSeconds) = try await remoteOne
				let (a, aSeconds) = try await remoteTwo
				result.set("concurrent-b", b)
				result.set("concurrent-a", a)
				result.set("concurrent-seconds", "\(bSeconds),\(aSeconds)")
				#expect(result.get("concurrent-b") == Self.exitB[0])
				#expect(result.get("concurrent-a") == Self.exitA[0])
				// Removing exit-b from the map affects only the workspace using it.
				try await fixture.request("delete", "exit-b")
				try await fixture.waitFor(
					one,
					.unavailable(stableID: candidates["exit-b"]!, reason: .notInNetworkMap),
					within: .seconds(60)
				)
				try await fixture.expectFailClosed(one, reason: .notInNetworkMap)
				try await result.set("after-delete-a", fixture.httpRemote(two, host: Self.reporter, family: .ipv4))
				#expect(result.get("after-delete-a") == Self.exitA[0])
			}
		}
		try result.encoded.write(toFile: fixture.directory + "/swift-result.json", atomically: true, encoding: .utf8)
	}
}

/// The harness's directory, control server and request channel.
struct Fixture: Sendable {
	let directory: String
	let control: String
	let ca: String
	let authKey: String
	private let counter = RequestCounter()

	init() throws {
		let environment = ExitNodeAcceptanceTests.environment
		directory = try #require(environment["SWIFT_TAILSCALE_EXIT_NODE_DIR"])
		control = try #require(environment["SWIFT_TAILSCALE_EXIT_NODE_CONTROL"])
		ca = try #require(environment["SWIFT_TAILSCALE_EXIT_NODE_CA"])
		let path = try #require(environment["SWIFT_TAILSCALE_EXIT_NODE_AUTH"])
		authKey = try String(contentsOf: URL(filePath: path), encoding: .utf8).filter { !$0.isWhitespace }
	}

	/// Runs `body` with a running, authorized node.
	func withWorkspace(
		_ hostname: String,
		identityFile: String? = nil,
		preferences: NodePreferences = NodePreferences(),
		body: @Sendable (TailscaleNode) async throws -> Void
	) async throws {
		var configuration = Tailscale::NodeConfiguration(
			controlURL: control,
			hostname: hostname,
			ephemeral: identityFile == nil
		)
		configuration.preferences.exitNodeID = preferences.exitNodeID
		let identity: NodeIdentity
		if let identityFile {
			identity = try await NodeIdentity(keyFile: identityFile)
		} else {
			identity = NodeIdentity()
		}
		let node = try TailscaleNode(configuration: configuration, identity: identity, authKey: authKey)
		// A saved selection blocks internet traffic before the first map.
		if let id = preferences.exitNodeID {
			#expect(await node.exitNodeStatus.selection == ExitNodeSelection.pending(stableID: id))
		}
		let ca = ca
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
				}
			}
			_ = try await node.selfNode()
			try await body(node)
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
		}
	}

	/// Waits until both exits are candidates and online; saves their IDs.
	func waitForCandidates(_ node: TailscaleNode) async throws -> [String: String] {
		for try await status in await node.exitNodeStatusUpdates() {
			let online = status.candidates.filter { $0.status == .online }
			let ids = Dictionary(online.map { ($0.hostname, $0.stableID) }, uniquingKeysWith: { first, _ in first })
			if ids["exit-a"] != nil, ids["exit-b"] != nil {
				let text = "exit-a \(ids["exit-a"]!)\nexit-b \(ids["exit-b"]!)\n"
				try text.write(toFile: directory + "/candidates.txt", atomically: true, encoding: .utf8)
				return ids
			}
		}
		throw NodeError.stopped
	}

	func readCandidates() async throws -> [String: String] {
		let text = try String(contentsOf: URL(filePath: directory + "/candidates.txt"), encoding: .utf8)
		return Dictionary(
			text.split(separator: "\n").map { line in
				let fields = line.split(separator: " ")
				return (String(fields[0]), String(fields[1]))
			},
			uniquingKeysWith: { first, _ in first }
		)
	}

	func waitForActive(
		_ node: TailscaleNode,
		_ id: String,
		within limit: Duration = .seconds(60)
	) async throws -> ExitNodeRoute {
		try await deadline(limit) {
			for try await status in await node.exitNodeStatusUpdates() {
				if case .active(let route) = status.selection, route.peer.stableID == id { return route }
			}
			throw NodeError.stopped
		}
	}

	func waitFor(_ node: TailscaleNode, _ selection: ExitNodeSelection, within limit: Duration) async throws {
		try await deadline(limit) {
			for try await status in await node.exitNodeStatusUpdates() where status.selection == selection { return }
			throw NodeError.stopped
		}
	}

	/// Internet dials, public lookups and proxied connections fail with the reason.
	func expectFailClosed(_ node: TailscaleNode, reason: ExitNodeUnavailableReason) async throws {
		await #expect(throws: NodeError.exitNodeUnavailable(reason)) {
			try await node.resolve(ExitNodeAcceptanceTests.reporter)
		}
		let remote = try SocketEndpoint(address: IPAddress("203.0.113.80"), port: 8080)
		do throws(SocketScopeError<Never>) {
			try await node.withTCPConnection(to: remote) { _ throws(Never) in }
			Issue.record("an internet dial succeeded while the exit node was unavailable")
		} catch {
			#expect(error == .operation(.exitNodeUnavailable(reason)))
		}
		#expect(try await proxyRemote(node, protocol: .socks5) == nil)
	}

	/// The reporter's view of this node's address. A limit under 20 s expects
	/// the request may not complete, and returns nil when it does not.
	func httpRemote(
		_ node: TailscaleNode,
		host: String,
		family: IPAddressFamily = .any,
		within limit: Duration = .seconds(20)
	) async throws -> String? {
		let attempt = { @Sendable () async throws -> String in
			try await deadline(limit) {
				try await node.withTCPConnection(to: host, port: 8080, family: family) {
					stream async throws -> String in
					try await stream.writeAll(
						Array("GET / HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n\r\n".utf8)
					)
					return try await Self.remote(in: Self.readAll(stream))
				}
			}
		}
		if limit >= .seconds(20) { return try await attempt() }
		return try? await attempt()
	}

	/// Repeats short requests until one completes; returns its remote address and
	/// the elapsed time in whole seconds.
	func eventually(_ node: TailscaleNode, within limit: Duration) async throws -> (String?, String) {
		let start = ContinuousClock.now
		while ContinuousClock.now - start < limit {
			if let remote = try await httpRemote(
				node,
				host: ExitNodeAcceptanceTests.reporter,
				family: .ipv4,
				within: .seconds(5)
			) {
				return (remote, String((ContinuousClock.now - start).components.seconds))
			}
		}
		return (nil, String(limit.components.seconds))
	}

	/// The reporter's UDP view of this node's IPv4 address.
	func udpRemote(_ node: TailscaleNode, to address: IPAddress) async throws -> String {
		let local = try await node.ipv4Address()
		return try await deadline(.seconds(20)) {
			try await node.withUDPSocket(at: SocketEndpoint(address: local, port: 40999)) {
				socket async throws -> String in
				let remote = SocketEndpoint(address: address, port: 9)
				// The session is established; repeat in case one datagram is lost.
				for _ in 0..<3 { try await socket.send(Array("who".utf8), to: remote) }
				return try await Self.remote(in: socket.receive().payload)
			}
		}
	}

	/// The reporter's view through the local proxy, or nil when it fails.
	func proxyRemote(_ node: TailscaleNode, protocol kind: ProxyProtocol) async throws -> String? {
		let proxy = LocalProxy(protocol: kind, dialTimeout: .seconds(10))
		let loops = MultiThreadedEventLoopGroup.singleton
		let (ready, signal) = AsyncStream<SocketAddress>.makeStream(bufferingPolicy: .bufferingNewest(1))
		return try await withThrowingTaskGroup(of: String?.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await proxy.run(node: node, on: loops) { signal.yield($0) }
				return nil
			}
			var iterator = ready.makeAsyncIterator()
			let address = try #require(await iterator.next())
			let channel = try await ProxyFixture.connect(to: address, on: loops)
			// A refused dial ends with the proxy's failure reply and a reset: a
			// failed connection, not a test error.
			let remote: String? = try? await channel.executeThenClose { inbound, outbound in
				try await outbound.write(
					ProxyFixture.request(
						protocol: kind,
						credentials: proxy.credentials,
						host: ExitNodeAcceptanceTests.reporter,
						port: 8080
					)
				)
				var received: [UInt8] = []
				var inboundIterator = inbound.makeAsyncIterator()
				let established = kind == .socks5 ? 14 : "HTTP/1.1 200 Connection Established\r\n\r\n".utf8.count
				while received.count < established, let buffer = try await inboundIterator.next() {
					received += Array(buffer: buffer)
				}
				let success =
					kind == .socks5
					? received.count >= 4 && received[3] == 0 : received.starts(with: Array("HTTP/1.1 200".utf8))
				guard received.count >= established, success else { return nil }
				received.removeFirst(established)
				try await outbound.write(
					ByteBuffer(
						string:
							"GET / HTTP/1.1\r\nHost: \(ExitNodeAcceptanceTests.reporter)\r\nConnection: close\r\n\r\n"
					)
				)
				while let buffer = try await inboundIterator.next() { received += Array(buffer: buffer) }
				return try Self.remote(in: received)
			}
			await proxy.shutdown()
			return remote
		}
	}

	/// Opens a connection through the current exit, switches to `id`, and checks
	/// that the old connection gets no answer through the new exit: it either
	/// stays silent or is reset (the new exit knows no such flow). Returns which.
	func liveSwitch(_ node: TailscaleNode, to id: String) async throws -> String {
		let remote = try SocketEndpoint(address: IPAddress("203.0.113.80"), port: 8080)
		return try await node.withTCPConnection(to: remote) { stream async throws -> String in
			try await node.updatePreferences { $0.exitNodeID = id }
			_ = try await waitForActive(node, id)
			do {
				try await stream.writeAll(Array("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".utf8))
			} catch {
				return "reset"
			}
			let receiver = stream.receiver
			do {
				let answered = try await deadline(.seconds(5)) { try await receiver.receive() }
				#expect(answered == nil, "the previous exit's connection still delivered data")
				return answered == nil ? "closed" : "answered"
			} catch is TimeoutFailure {
				return "silent"
			} catch {
				return "reset"
			}
		}
	}

	/// Asks the harness to change an exit node and waits until it has.
	func request(_ action: String, _ exit: String) async throws {
		let number = counter.next()
		let base = directory + "/requests/" + String(String(1000 + number).dropFirst())
		try "{\"action\":\"\(action)\",\"exit\":\"\(exit)\"}".write(
			toFile: base + ".json",
			atomically: true,
			encoding: .utf8
		)
		try await deadline(.seconds(120)) {
			while !FileManager.default.fileExists(atPath: base + ".done") {
				try await Task.sleep(for: .milliseconds(50))
			}
		}
		let done = try String(contentsOf: URL(filePath: base + ".done"), encoding: .utf8)
		#expect(done.contains("\"ok\": true"), "\(action) \(exit): \(done)")
	}

	static func readAll(_ stream: borrowing TCPStream) async throws -> [UInt8] {
		var bytes: [UInt8] = []
		while let chunk = try await stream.receive() { bytes += chunk }
		return bytes
	}

	/// The `remote` field of the reporter's JSON body.
	static func remote(in bytes: [UInt8]) throws -> String {
		let text = String(decoding: bytes, as: UTF8.self)
		guard let start = text.firstRange(of: "\"remote\": \"")?.upperBound,
			let end = text[start...].firstIndex(of: "\"")
		else { throw NodeError.invalidControlResponse }
		return String(text[start..<end])
	}
}

struct TimeoutFailure: Error {}

/// `body`, or `TimeoutFailure` after `limit`.
func deadline<R: Sendable>(_ limit: Duration, _ body: @escaping @Sendable () async throws -> R) async throws -> R {
	try await withThrowingTaskGroup(of: R.self) { group in
		defer { group.cancelAll() }
		group.addTask { try await body() }
		group.addTask {
			try await Task.sleep(for: limit)
			throw TimeoutFailure()
		}
		return try await group.next()!
	}
}

/// Evidence for the harness, written as JSON at the end.
final class ResultLog: Sendable {
	private let values = Mutex<[String: String]>([:])
	func set(_ key: String, _ value: String?) { values.withLock { $0[key] = value ?? "none" } }
	func get(_ key: String) -> String? { values.withLock { $0[key] } }
	var encoded: String {
		let entries = values.withLock { $0 }.sorted { $0.key < $1.key }
		return "{" + entries.map { "\"\($0.key)\":\"\($0.value)\"" }.joined(separator: ",") + "}"
	}
}

final class RequestCounter: Sendable {
	private let value = Mutex(0)
	func next() -> Int {
		value.withLock {
			$0 += 1; return $0
		}
	}
}
