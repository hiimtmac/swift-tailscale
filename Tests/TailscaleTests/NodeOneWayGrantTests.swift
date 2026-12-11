// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOSSL
import PlatformFoundation
import Testing

@testable import Tailscale

/// Run by `scripts/interop/live.py run core-api --scenario one-way`, whose policy grants only
/// destination ports 4000 and 8000: nothing toward this node's ports. TCP replies pass as
/// non-SYN segments (DP3) and UDP replies as recorded flows (DP4).
@Suite("One-way grants with pinned Headscale and Go", .timeLimit(.minutes(2)))
struct NodeOneWayGrantTests {
	@Test(
		"Replies to this node's TCP connections and UDP flows need no grant; ungranted connections stay dropped",
		.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_ONE_WAY_DIR"] != nil)
	)
	func oneWay() async throws {
		let env = ProcessInfo.processInfo.environment
		let directory = try #require(env["SWIFT_TAILSCALE_ONE_WAY_DIR"])
		let control = try #require(env["SWIFT_TAILSCALE_CORE_API_CONTROL"])
		let ca = try #require(env["SWIFT_TAILSCALE_CORE_API_CA"])
		let authFile = try #require(env["SWIFT_TAILSCALE_CORE_API_AUTH"])
		let auth = try String(contentsOf: URL(filePath: authFile), encoding: .utf8)
		let clock = ContinuousClock()
		let node = try TailscaleNode(
			configuration: .init(controlURL: control, hostname: "swift-one-way", ephemeral: true),
			authKey: auth
		)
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
					// The completed exchange cancelled this deadline.
				}
			}
			group.addTask { try await self.exercise(node: node, directory: directory, clock: clock) }
			_ = try await group.next()
			await node.shutdown()
			try "complete".write(toFile: directory + "/swift-done", atomically: true, encoding: .utf8)
			group.cancelAll()
			try await group.waitForAll()
		}
	}

	private func exercise(node: TailscaleNode, directory: String, clock: ContinuousClock) async throws {
		#expect(try await node.authorization() == .authorized)
		var updates = await node.peerUpdates().makeAsyncIterator()
		var found: NodeInfo?
		while let peers = try await updates.next() {
			if let peer = peers.first(where: { $0.hostname == "go-one-way" }) {
				found = peer
				break
			}
		}
		let peer = try #require(found)
		let localAddresses = try await [node.ipv4Address(), node.ipv6Address()]
		let peerAddresses = try [#require(peer.ipv4Address), #require(peer.ipv6Address)]
		for remote in peerAddresses {
			try await node.withTCPConnection(
				to: peer.hostname,
				port: 8000,
				family: remote.isIPv4 ? .ipv4 : .ipv6
			) { stream throws(NodeError) in
				try await stream.writeAll([5, 6, 7, 8])
				#expect(try await stream.receive() == [5, 6, 7, 8])
				try await stream.finishSending()
				#expect(try await stream.receive() == nil)
				print("Swift one-way TCP echo: \(remote)")
			}
		}
		for (local, remote) in zip(localAddresses, peerAddresses) {
			try await node.withUDPSocket(at: .init(address: local, port: 4002)) { socket throws(NodeError) in
				let destination = SocketEndpoint(address: remote, port: 4000)
				let message = try await socket.echo(to: destination, clock: clock)
				#expect(message.payload == [1, 2, 3, 4])
				#expect(message.remote == destination)
				print("Swift one-way UDP echo: \(remote)")
			}
		}
		try await withThrowingTaskGroup(of: Void.self) { listeners in
			defer { listeners.cancelAll() }
			let accepted = OneWayAcceptCount()
			let ready = OneWayAcceptCount()
			for local in localAddresses {
				listeners.addTask {
					do {
						try await node.withTCPListener(at: .init(address: local, port: 8001)) { listener in
							await ready.increment()
							while true {
								try await listener.withConnection { _ throws(NodeError) in await accepted.increment() }
							}
						}
					} catch {
						guard Task.isCancelled else { throw error }
					}
				}
			}
			while await ready.count != localAddresses.count { await Task.yield() }
			let addresses = "[" + localAddresses.map { "\"\($0)\"" }.joined(separator: ",") + "]"
			try addresses.write(toFile: directory + "/swift-ready.json", atomically: true, encoding: .utf8)
			while !FileManager.default.fileExists(atPath: directory + "/go-result.json") {
				try await clock.sleep(for: .milliseconds(20))
			}
			#expect(await accepted.count == 0)
			listeners.cancelAll()
			try await listeners.waitForAll()
		}
	}
}

private actor OneWayAcceptCount {
	var count = 0

	func increment() {
		count += 1
	}
}
