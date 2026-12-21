// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOSSL
import PlatformFoundation
import Synchronization
import Testing

@testable import Tailscale

/// Headscale's `nodes expire` against a live node and a Go tsnet peer
/// (`make interop SCENARIO=key-expiry`). The fixture expires and extends keys
/// and cuts this node's control connection when the test asks it to.
@Suite("Node key expiry with pinned Headscale and Go", .timeLimit(.minutes(3)))
struct NodeKeyExpiryLiveTests {
	static let hostname = "swift-key-expiry"
	static let goHostname = "go-key-expiry"

	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_KEY_EXPIRY_DIR"] != nil))
	func integration() async throws {
		let env = ProcessInfo.processInfo.environment
		let fixture = try KeyExpiryFixture(directory: #require(env["SWIFT_TAILSCALE_KEY_EXPIRY_DIR"]))
		let control = try #require(env["SWIFT_TAILSCALE_KEY_EXPIRY_CONTROL"])
		let ca = try #require(env["SWIFT_TAILSCALE_KEY_EXPIRY_CA"])
		let auth = try String(
			contentsOf: URL(filePath: #require(env["SWIFT_TAILSCALE_KEY_EXPIRY_AUTH"])),
			encoding: .utf8
		)
		let identityPath = fixture.directory + "/swift-identity.json"
		let clock = ContinuousClock()

		// The first run: expiry and extension of either key, then control lost
		// while this node's key runs out.
		let originalKey = try await withNode(
			identity: NodeIdentity(keyFile: identityPath),
			control: control,
			ca: ca,
			authKey: auth
		) { node throws in
			#expect(try await node.authorization() == .authorized)
			let peer = try await Self.goPeer(of: node)
			let key = try await node.selfNode().nodeKey
			#expect(try await node.reaches(peer, clock: clock))
			print("Key expiry: joined as \(key), Go peer \(peer.id)")

			try await fixture.request("expire", node: Self.hostname)
			try await within(40, "keyExpired") { try await node.waitForAuthorization(.keyExpired) }
			#expect(try await !node.reaches(peer, clock: clock, attempts: 8))
			try await within(20, "Go flags this node") { try await fixture.waitForGo { $0.swift?.expired == true } }
			print("Key expiry: own key expired; Go flags this node")

			try await fixture.request("extend", node: Self.hostname)
			try await within(20, "authorized") { try await node.waitForAuthorization(.authorized) }
			try await within(20, "Go unflags this node") { try await fixture.waitForGo { $0.swift?.expired == false } }
			#expect(try await node.reaches(peer, clock: clock))
			print("Key expiry: own key extended without a restart")

			// Headscale marks the peer expired itself, so its key keeps its bytes, as in
			// Go's flagExpiredPeers; nothing is sent to it, and a ping fails.
			try await fixture.request("expire", node: Self.goHostname)
			let expired = try await within(20, "peer expiry") {
				try await node.waitForPeer(Self.goHostname) { $0.nodeKeyExpiry != peer.nodeKeyExpiry }
			}
			try await within(20, "Go needs login") { try await fixture.waitForGo { $0.backend == "NeedsLogin" } }
			await #expect(throws: NodeError.self) {
				try await node.ping(#require(peer.ipv4Address), timeout: .seconds(3))
			}
			#expect(try await !node.reaches(peer, clock: clock, attempts: 8))
			print("Key expiry: Go key expired at \(expired.nodeKeyExpiry ?? "-"); unreachable")

			try await fixture.request("extend", node: Self.goHostname)
			try await within(20, "peer extension") {
				try await node.waitForPeer(Self.goHostname) { $0.nodeKeyExpiry != expired.nodeKeyExpiry }
			}
			try await within(20, "Go running") { try await fixture.waitForGo { $0.backend == "Running" } }
			#expect(try await node.reaches(peer, clock: clock))
			_ = try await node.ping(#require(peer.ipv4Address), timeout: .seconds(10))
			print("Key expiry: Go key extended")

			// The local timer alone ends tailnet access when control is unreachable.
			let extended = try await node.selfNode().nodeKeyExpiry
			try await fixture.request("expire", node: Self.hostname, seconds: 15)
			try await within(10, "new expiry") { try await node.waitForSelf { $0.nodeKeyExpiry != extended } }
			try await fixture.request("cut")
			let cutAt = clock.now
			try await within(40, "keyExpired") { try await node.waitForAuthorization(.keyExpired) }
			print("Key expiry: expired \(cutAt.duration(to: clock.now)) after control was cut")
			#expect(try await !node.reaches(peer, clock: clock, attempts: 8))
			try await fixture.request("restore")
			return key
		}

		// A restart with the expired key persisted, then the same without an auth key.
		let restartedKey = try await withNode(
			identity: NodeIdentity(keyFile: identityPath),
			control: control,
			ca: ca,
			authKey: auth
		) { node throws in
			#expect(try await node.authorization() == .authorized)
			let key = try await node.selfNode().nodeKey
			let peer = try await Self.goPeer(of: node)
			#expect(try await node.reaches(peer, clock: clock))
			try await within(20, "Go sees the restarted key") {
				try await fixture.waitForGo { $0.swift?.expired == false && $0.swift?.key == key }
			}
			print("Key expiry: restarted with an auth key as \(key) (was \(originalKey))")
			return key
		}
		// Pinned Headscale re-authorizes the persisted key when an auth key comes
		// with it, so control never reports it expired and nothing is regenerated.
		#expect(restartedKey == originalKey)
		#expect(try await NodeIdentity(keyFile: identityPath).nodePublicKey == restartedKey)

		try await fixture.request("expire", node: Self.hostname)
		try await withNode(
			identity: NodeIdentity(keyFile: identityPath),
			control: control,
			ca: ca,
			authKey: nil
		) { node throws in
			guard case .interactiveRequired(let url) = try await node.authorization() else {
				Issue.record("Expected interactive authorization after a restart with an expired key")
				return
			}
			// Headscale names its own address, not the relay in front of it.
			#expect(url.hasPrefix("https://localhost:") && url.contains("/register/"))
			print("Key expiry: restarted without an auth key: interactive login at \(url)")
		}
		// Without one, control reports the key expired: a new key waits for the login.
		let finalKey = try await NodeIdentity(keyFile: identityPath).nodePublicKey
		#expect(finalKey != restartedKey)
		print("Key expiry: regenerated \(finalKey) for the interactive login")
		try "complete".write(toFile: fixture.directory + "/swift-done", atomically: true, encoding: .utf8)
	}

	/// Runs a non-ephemeral node for `body`, then shuts it down.
	private func withNode<T: Sendable>(
		identity: consuming NodeIdentity,
		control: String,
		ca: String,
		authKey: String?,
		_ body: @Sendable (TailscaleNode) async throws -> T
	) async throws -> T {
		let node = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: Self.hostname),
			identity: identity,
			authKey: authKey
		)
		return try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) -> T in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
				}
			}
			let result = try await body(node)
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
			return result
		}
	}

	private static func goPeer(of node: TailscaleNode) async throws -> NodeInfo {
		try await within(20, "Go peer") { try await node.waitForPeer(goHostname) { _ in true } }
	}
}

/// The fixture's request files and the Go peer's published status.
private struct KeyExpiryFixture {
	struct GoStatus: Decodable {
		struct Peer: Decodable {
			let expired: Bool
			let key: String
		}

		let backend: String
		let swift: Peer?
	}

	struct Result: Decodable {
		let ok: Bool
		let error: String?
	}

	let directory: String
	private let counter = KeyExpiryCounter()

	init(directory: String) {
		self.directory = directory
	}

	func request(_ action: String, node: String? = nil, seconds: Int? = nil) async throws {
		let index = await counter.next()
		let name = directory + "/requests/" + String(1000 + index)
		var body = "{\"action\":\"\(action)\""
		if let node { body += ",\"node\":\"\(node)\"" }
		if let seconds { body += ",\"seconds\":\(seconds)" }
		try (body + "}").write(toFile: name + ".tmp", atomically: true, encoding: .utf8)
		try FileManager.default.moveItem(atPath: name + ".tmp", toPath: name + ".json")
		while !FileManager.default.fileExists(atPath: name + ".done") {
			try await ContinuousClock().sleep(for: .milliseconds(50))
		}
		let result = try JSONDecoder().decode(Result.self, from: Data(contentsOf: URL(filePath: name + ".done")))
		if !result.ok { Issue.record("Fixture \(action) failed: \(result.error ?? "")") }
	}

	func waitForGo(_ condition: @Sendable (GoStatus) -> Bool) async throws {
		let path = URL(filePath: directory + "/go-status.json")
		while true {
			if let data = try? Data(contentsOf: path),
				let status = try? JSONDecoder().decode(GoStatus.self, from: data),
				condition(status)
			{
				return
			}
			try await ContinuousClock().sleep(for: .milliseconds(100))
		}
	}
}

private actor KeyExpiryCounter {
	var value = 0

	func next() -> Int {
		value += 1
		return value
	}
}

extension TailscaleNode {
	fileprivate func waitForAuthorization(_ expected: Authorization) async throws {
		var states = stateUpdates().makeAsyncIterator()
		while let state = try await states.next() {
			if state.authorization == expected { return }
		}
		Issue.record("State updates ended before \(expected)")
	}

	@discardableResult
	fileprivate func waitForPeer(_ hostname: String, _ condition: @Sendable (NodeInfo) -> Bool) async throws -> NodeInfo
	{
		var updates = peerUpdates().makeAsyncIterator()
		while let peers = try await updates.next() {
			if let peer = peers.first(where: { $0.hostname == hostname }), condition(peer) { return peer }
		}
		throw NodeError.nameNotFound
	}

	fileprivate func waitForSelf(_ condition: @Sendable (NodeInfo) -> Bool) async throws {
		while try await !condition(selfNode()) {
			try await ContinuousClock().sleep(for: .milliseconds(50))
		}
	}

	/// Whether a UDP echo reaches `peer` within `attempts` quarter-second tries.
	fileprivate func reaches(_ peer: NodeInfo, clock: ContinuousClock, attempts: Int = 80) async throws -> Bool {
		let destination = try SocketEndpoint(address: #require(peer.ipv4Address), port: 4000)
		let local = try await SocketEndpoint(address: ipv4Address(), port: EchoPorts.next())
		return try await withThrowingTaskGroup(of: Bool.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await clock.sleep(for: .milliseconds(250) * attempts)
				return false
			}
			group.addTask {
				do {
					return try await self.withUDPSocket(at: local) { socket throws(NodeError) in
						_ = try await socket.echo(to: destination, clock: clock)
						return true
					}
				} catch {
					// An expired key may refuse the send itself; that is unreachable too.
					if !Task.isCancelled { print("Key expiry: echo to \(destination) failed: \(error)") }
					return false
				}
			}
			return try await group.next() ?? false
		}
	}
}

/// Distinct local ports, so no echo socket waits on one still closing.
private enum EchoPorts {
	private static let counter = Atomic<UInt16>(5000)

	static func next() -> UInt16 {
		counter.add(1, ordering: .relaxed).newValue
	}
}

private struct StepTimedOut: Error, CustomStringConvertible {
	let description: String
}

/// Runs one awaited step with its own deadline, so a stuck step names itself.
@discardableResult
private func within<T: Sendable>(
	_ seconds: Int,
	_ step: String,
	_ body: @escaping @Sendable () async throws -> T
) async throws -> T {
	try await withThrowingTaskGroup(of: T?.self) { group in
		defer { group.cancelAll() }
		group.addTask { try await body() }
		group.addTask {
			try await ContinuousClock().sleep(for: .seconds(seconds))
			return nil
		}
		guard let result = try await group.next(), let value = result else {
			throw StepTimedOut(description: "\(step) did not happen within \(seconds) s")
		}
		return value
	}
}
