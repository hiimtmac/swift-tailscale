// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOSSL
import PlatformFoundation
import Testing

@testable import Tailscale

@Suite("Public API with pinned Headscale and Go", .timeLimit(.minutes(2)))
struct NodeNativeTests {
	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_CORE_API_DIR"] != nil))
	func integration() async throws {
		let env = ProcessInfo.processInfo.environment
		let directory = try #require(env["SWIFT_TAILSCALE_CORE_API_DIR"])
		let control = try #require(env["SWIFT_TAILSCALE_CORE_API_CONTROL"])
		let ca = try #require(env["SWIFT_TAILSCALE_CORE_API_CA"])
		let authFile = try #require(env["SWIFT_TAILSCALE_CORE_API_AUTH"])
		let auth = try String(contentsOf: URL(filePath: authFile), encoding: .utf8)
		let clock = ContinuousClock()
		let identityPath = directory + "/swift-identity.json"
		let identity = try await NodeIdentity(keyFile: identityPath)
		let node = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: "swift-core-api", ephemeral: true),
			identity: identity,
			authKey: auth
		)
		var originalKey: String?
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: clock, trustRoots: .file(ca))
				}
			}
			group.addTask {
				do {
					try await clock.sleep(for: .seconds(100))
					throw NodeError.timedOut
				} catch is CancellationError {
					// The successful operation or failed service cancelled this deadline.
				}
			}
			group.addTask {
				try await self.exercise(node: node, directory: directory, clock: clock)
			}
			_ = try await group.next()

			var states = await node.stateUpdates().makeAsyncIterator()
			#expect(try await states.next()?.phase == .running)
			originalKey = try await node.selfNode().nodeKey
			#expect(try await node.shutdown(timeout: .seconds(30)))
			#expect(try await states.next()?.phase == .stopped)
			#expect(try await states.next() == nil)
			try "complete".write(toFile: directory + "/swift-done", atomically: true, encoding: .utf8)
			group.cancelAll()
			try await group.waitForAll()
		}
		print("Native primary node joined")
		try await checkAuthorization(
			control: control,
			ca: ca,
			authKey: "invalid-synthetic-auth-key",
			expected: .rejected
		)
		print("Native rejected authorization joined")
		try await checkAuthorization(control: control, ca: ca, authKey: nil, expected: .interactive)
		print("Native interactive authorization joined")
		try await checkLogout(control: control, ca: ca, authKey: auth)
		print("Native logout joined")
		try await checkReplacedLogin(control: control, ca: ca, authKey: auth, directory: directory)
		print("Native replaced login joined")
		// The public custom-storage path must restore the same live identity too.
		let saved = try Data(contentsOf: URL(filePath: identityPath))
		let restored = try NodeIdentity(serialized: Array(saved).span)
		#expect(restored.nodePublicKey == originalKey)
		let restarted = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: "swift-core-api", ephemeral: true),
			identity: restored,
			authKey: auth
		)
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await restarted.run { owner throws(NodeError) in
					try await owner.runNative(clock: clock, trustRoots: .file(ca))
				}
			}
			#expect(try await restarted.authorization() == .authorized)
			#expect(try await restarted.selfNode().nodeKey == originalKey)
			await restarted.shutdown()
			try await group.waitForAll()
		}
	}

	private enum ExpectedAuthorization {
		case rejected, interactive
	}

	private func checkAuthorization(
		control: String,
		ca: String,
		authKey: String?,
		expected: ExpectedAuthorization
	) async throws {
		print("Native authorization phase: \(expected)")
		let node = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: "swift-auth-check", ephemeral: true),
			authKey: authKey
		)
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				do throws(NodeError) {
					try await node.run { owner throws(NodeError) in
						try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
					}
				} catch {
					guard expected == .rejected, error == .authKeyRejected else { throw error }
				}
			}
			if expected == .rejected {
				await #expect(throws: NodeError.authKeyRejected) { try await node.authorization() }
			} else {
				let response = try await node.authorization()
				guard case .interactiveRequired(let url) = response else {
					Issue.record("Expected interactive authorization")
					await node.shutdown()
					try await group.waitForAll()
					return
				}
				#expect(url.hasPrefix(control))
			}
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	private func exercise(
		node: TailscaleNode,
		directory: String,
		clock: ContinuousClock
	) async throws {
		var first = await node.peerUpdates().makeAsyncIterator()
		var second = await node.peerUpdates().makeAsyncIterator()
		#expect(try await node.authorization() == .authorized)
		var found: NodeInfo?
		while let peers = try await first.next() {
			if let peer = peers.first(where: { $0.hostname == "go-core-api" }) {
				found = peer
				break
			}
		}
		let peer = try #require(found)
		print("Native peer metadata: relay=\(String(describing: peer.derpRegion)), endpoints=\(peer.underlayAddresses)")
		#expect(try await second.next()?.contains(where: { $0.id == peer.id }) == true)
		#expect(try await node.peer(named: peer.fullyQualifiedName(trailingDot: true))?.id == peer.id)
		let selfInfo = try await node.selfNode()
		#expect(selfInfo.hostname == "swift-core-api")
		let localAddresses = try await [node.ipv4Address(), node.ipv6Address()]
		let peerAddresses = try [#require(peer.ipv4Address), #require(peer.ipv6Address)]
		for address in peerAddresses {
			#expect(try await node.peer(tailnetIP: address)?.id == peer.id)
			#expect(try await node.peers(routingTo: address).contains(where: { $0.id == peer.id }))
			let resolved = try await node.resolve(
				peer.fullyQualifiedName(trailingDot: true).uppercased(),
				family: address.isIPv4 ? .ipv4 : .ipv6
			)
			#expect(resolved.address == address)
			#expect(resolved.hostname == peer.fullyQualifiedName(trailingDot: true).uppercased())
		}
		await #expect(throws: NodeError.nameNotFound) { try await node.resolve("go-core-api-updated") }
		try await withThrowingTaskGroup(of: Void.self) { applications in
			defer { applications.cancelAll() }
			let ready = NativeSocketReadiness()
			for local in localAddresses {
				applications.addTask {
					do {
						try await node.withUDPSocket(at: .init(address: local, port: 4001)) {
							socket throws(NodeError) in
							await ready.opened()
							while true {
								let message = try await socket.receive()
								try await socket.send(message.payload, to: message.remote)
							}
						}
					} catch {
						// Echo sockets remain open until Go confirms receipt; UDP
						// send acceptance alone does not promise delivery at close.
						guard Task.isCancelled else { throw error }
					}
				}
				applications.addTask {
					do {
						try await node.withTCPListener(at: .init(address: local, port: 8001)) { listener in
							await ready.opened()
							while true {
								try await listener.withConnection { stream throws(NodeError) in
									let context = try await node.peer(tailnetIP: stream.remoteEndpoint.address)
									#expect(context?.id == peer.id)
									#expect(context?.nodeKey == peer.nodeKey)
									guard let bytes = try await stream.receive() else { throw .connectionReset }
									try await stream.writeAll(bytes)
									try await stream.finishSending()
								}
							}
						}
					} catch {
						// The test owns listener cancellation after both sides finish.
						guard Task.isCancelled else { throw error }
					}
				}
			}
			while await ready.count != 4 { await Task.yield() }
			let addresses = "[" + localAddresses.map { "\"\($0)\"" }.joined(separator: ",") + "]"
			try addresses.write(toFile: directory + "/swift-ready.json", atomically: true, encoding: .utf8)
			for (local, remote) in zip(localAddresses, peerAddresses) {
				try await node.withUDPSocket(at: .init(address: local, port: 4002)) { socket throws(NodeError) in
					let destination = try await node.resolve(
						peer.hostname,
						family: remote.isIPv4 ? .ipv4 : .ipv6
					).endpoint(port: 4000)
					#expect(destination.address == remote)
					let message = try await socket.echo(to: destination, clock: clock)
					#expect(message.payload == [1, 2, 3, 4])
					#expect(message.remote == destination)
					print("Swift UDP echo: \(destination)")
				}
				try await node.withTCPConnection(
					to: remote.isIPv4 ? peer.hostname : peer.fullyQualifiedName(trailingDot: true),
					port: 8000,
					family: remote.isIPv4 ? .ipv4 : .ipv6
				) { stream throws(NodeError) in
					#expect(stream.remoteEndpoint.address == remote)
					try await stream.writeAll([5, 6, 7, 8])
					let response = try await stream.receive()
					#expect(response == [5, 6, 7, 8])
					try await stream.finishSending()
					let eof = try await stream.receive()
					#expect(eof == nil)
					print("Swift TCP echo: \(remote)")
				}
			}
			while !FileManager.default.fileExists(atPath: directory + "/go-result.json") {
				try await clock.sleep(for: .milliseconds(20))
			}
			applications.cancelAll()
			try await applications.waitForAll()
		}
		while let update = try await first.next() {
			if update.contains(where: { $0.id == peer.id && $0.hostname == "go-core-api-updated" }) { break }
		}
		#expect(try await node.peer(named: "go-core-api") == nil)
		#expect(try await node.peer(named: "go-core-api-updated")?.id == peer.id)
		await #expect(throws: NodeError.nameNotFound) { try await node.resolve("go-core-api") }
		await #expect(throws: NodeError.nameNotFound) {
			try await node.resolve(peer.fullyQualifiedName(trailingDot: true))
		}
		#expect(try await node.resolve("GO-CORE-API-UPDATED").address == peer.ipv4Address)
		#expect(try await node.resolve("go-core-api-updated", family: .ipv6).address == peer.ipv6Address)
		#expect(peer.hostname == "go-core-api")
		try await exerciseAccount(node: node, peer: peer, directory: directory, clock: clock)
	}

	/// WhoIs, ping, the network report and renaming, against the live Go peer.
	private func exerciseAccount(
		node: TailscaleNode,
		peer: NodeInfo,
		directory: String,
		clock: ContinuousClock
	) async throws {
		let peerAddress = try #require(peer.ipv4Address)
		let identity = try #require(try await node.whoIs(peerAddress))
		#expect(identity.node.id == peer.id)
		#expect(!identity.user.loginName.isEmpty)
		#expect(try await node.selfNode().user != nil)
		print("Native WhoIs: user=\(identity.user.loginName), capabilities=\(identity.capabilities.keys.sorted())")
		let ping = try await node.ping(peerAddress, timeout: .seconds(10))
		#expect(ping.peer.id == peer.id)
		if directory.hasSuffix("/relay") {
			guard case .relay = ping.path else {
				Issue.record("Relay scenario ping took \(ping.path)")
				return
			}
		}
		print("Native ping: \(ping.path) in \(ping.latency)")
		let path = try await node.currentPath(to: peer)
		#expect(path != nil)
		if directory.hasSuffix("/relay") {
			guard case .relay = path else {
				Issue.record("Relay scenario current path is \(String(describing: path))")
				return
			}
		}
		await #expect(throws: NodeError.nameNotFound) { try await node.currentPath(to: node.selfNode()) }
		let tailnet = try await node.currentTailnet()
		#expect(try await tailnet.magicDNSSuffix == (node.selfNode().tailnet))
		print("Native path: \(String(describing: path)); tailnet: \(tailnet)")
		let report = try await node.networkReport()
		#expect(!report.regions.isEmpty)
		#expect(report.homeRegion == report.regions.first?.id)
		let home = String(describing: report.homeRegion)
		let endpoint = String(describing: report.publicEndpoint)
		print("Native report: regions=\(report.regions.map(\.id)), home=\(home), public=\(endpoint)")
		try await print("Native certificate domains: \(node.certificateDomains())")
		try await node.setHostname("swift-core-api-renamed")
		while try await node.selfNode().hostname != "swift-core-api-renamed" {
			try await clock.sleep(for: .milliseconds(50))
		}
		print("Native rename: swift-core-api-renamed")
	}

	/// The offline sign-out fallback: a replaced login keeps the machine key, so
	/// control updates the existing device; a new identity registers another one.
	private func checkReplacedLogin(control: String, ca: String, authKey: String, directory: String) async throws {
		let path = directory + "/relogin-identity.json"
		let first = try await joined(
			identity: NodeIdentity(keyFile: path),
			control: control,
			ca: ca,
			authKey: authKey
		)
		let replaced = try await NodeIdentity(keyFile: path).replacingLogin()
		let replacedNodeKey = replaced.nodePublicKey
		let second = try await joined(identity: replaced, control: control, ca: ca, authKey: authKey)
		#expect(second.machineKey == first.machineKey)
		#expect(second.nodeKey == replacedNodeKey)
		#expect(second.nodeKey != first.nodeKey)
		let (fresh, peers) = try await joinedWithPeers(
			identity: NodeIdentity(),
			control: control,
			ca: ca,
			authKey: authKey
		)
		#expect(fresh.machineKey != first.machineKey)
		let stale = peers.filter { $0.nodeKey == first.nodeKey }.map(\.id)
		let current = peers.filter { $0.machineKey == first.machineKey }.map { "\($0.id) \($0.fullyQualifiedName())" }
		print("Native replaced login: peers holding the old node key=\(stale), same machine=\(current)")
		// Pinned Headscale v0.29.8 keeps one device per machine key: the replaced
		// login takes over its record and name, and the old node key is gone.
		#expect(second.id == first.id)
		#expect(second.fullyQualifiedName() == first.fullyQualifiedName())
		#expect(stale.isEmpty)
		#expect(fresh.id != first.id)
		print("Native replaced login: first id=\(first.id) \(first.fullyQualifiedName())")
		print("Native replaced login: same machine id=\(second.id) \(second.fullyQualifiedName())")
		print("Native replaced login: new machine id=\(fresh.id) \(fresh.fullyQualifiedName())")
	}

	/// Runs a non-ephemeral node until its first map and returns its self node.
	private func joined(
		identity: consuming NodeIdentity,
		control: String,
		ca: String,
		authKey: String
	) async throws -> NodeInfo {
		try await joinedWithPeers(identity: identity, control: control, ca: ca, authKey: authKey).node
	}

	private func joinedWithPeers(
		identity: consuming NodeIdentity,
		control: String,
		ca: String,
		authKey: String
	) async throws -> (node: NodeInfo, peers: [NodeInfo]) {
		let node = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: "swift-relogin"),
			identity: identity,
			authKey: authKey
		)
		return try await withThrowingTaskGroup(of: Void.self) {
			group async throws(any Error) -> (node: NodeInfo, peers: [NodeInfo]) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
				}
			}
			let info = try await node.selfNode()
			var updates = await node.peerUpdates().makeAsyncIterator()
			let peers = try await updates.next() ?? []
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
			return (info, peers)
		}
	}

	/// Logout expires the key at control and starts a fresh interactive login.
	private func checkLogout(control: String, ca: String, authKey: String) async throws {
		let node = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: "swift-logout-check", ephemeral: true),
			authKey: authKey
		)
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
				}
			}
			#expect(try await node.authorization() == .authorized)
			let before = try await node.selfNode().nodeKey
			try await node.logout()
			var states = await node.stateUpdates().makeAsyncIterator()
			while let state = try await states.next() {
				if case .interactiveRequired(let url) = state.authorization {
					#expect(url.hasPrefix(control))
					break
				}
			}
			guard case .interactiveRequired = try await node.authorization() else {
				Issue.record("Expected interactive authorization after logout")
				await node.shutdown()
				try await group.waitForAll()
				return
			}
			#expect(await node.state.phase == .running)
			print("Native logout: \(before) -> interactive login")
			await node.shutdown()
			try await group.waitForAll()
		}
	}
}

extension UDPSocket {
	borrowing func echo(
		to destination: SocketEndpoint,
		clock: ContinuousClock
	) async throws(NodeError) -> UDPDatagram {
		// UDP permits startup/discovery loss. Retry this idempotent application
		// request while the receiver waits; the enclosing test owns the deadline.
		let sender = sender
		do {
			return try await withThrowingTaskGroup(of: Void.self) { retries in
				defer { retries.cancelAll() }
				retries.addTask {
					while !Task.isCancelled {
						try await sender.send([1, 2, 3, 4], to: destination)
						try await clock.sleep(for: .milliseconds(250))
					}
				}
				return try await receive()
			}
		} catch {
			throw .service(error, in: .forwarding)
		}
	}
}

private actor NativeSocketReadiness {
	var count = 0

	func opened() {
		count += 1
	}
}
