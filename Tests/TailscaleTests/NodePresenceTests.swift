// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import Netstack
import Testing

@testable import Control
@testable import Tailscale

@Suite("ts_control map-stream incremental presence", .timeLimit(.minutes(1)))
struct NodePresenceTests {
	@Test("Online-only and unrelated patches do not reuse a stale last-seen field")
	func incrementalPresence() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			_ = try await node.authorization()
			let fixture = NodePresenceFixture(node: node)
			let snapshot = try NetmapSnapshot.nodeTestFixture()
			var peer = try #require(snapshot.peers[2])
			peer.online = false
			peer.lastSeen = try ControlTimestamp("2026-10-21T01:00:00Z")
			var full = MapResponse()
			full.node = snapshot.node
			full.peers = [peer]
			try await fixture.apply(full, observedAt: .seconds(1), replacing: true)
			#expect(
				try await node.peer(named: "peer2")?.status
					== .offline(lastSeen: peer.lastSeen?.text, observedAt: .seconds(1))
			)

			var online = MapResponse()
			online.onlineChange.values = [2: true]
			try await fixture.apply(online, observedAt: .seconds(2))
			#expect(try await node.peer(named: "peer2")?.status == .online)

			var patch = PeerChange()
			patch.nodeId = 2
			patch.endpoints = []
			var unrelated = MapResponse()
			unrelated.peersChangedPatch = [patch]
			try await fixture.apply(unrelated, observedAt: .seconds(3))
			#expect(try await node.peer(named: "peer2")?.status == .online)

			var seen = MapResponse()
			seen.peerSeenChange.values = [2: true]
			try await fixture.apply(seen, observedAt: .seconds(4))
			let offline = NodeStatus.offline(lastSeen: nil, observedAt: .seconds(4))
			#expect(try await node.peer(named: "peer2")?.status == offline)
			seen.peerSeenChange.values = [2: false]
			try await fixture.apply(seen, observedAt: .seconds(5))
			#expect(try await node.peer(named: "peer2")?.status == offline)

			// Rust's PeerChange replaces the synthesized online/seen update for
			// this ID. An unknown status in that patch preserves existing presence.
			unrelated.onlineChange.values = [2: true]
			try await fixture.apply(unrelated, observedAt: .seconds(6))
			#expect(try await node.peer(named: "peer2")?.status == offline)

			patch.online = true
			patch.lastSeen = peer.lastSeen
			unrelated.peersChangedPatch = [patch]
			try await fixture.apply(unrelated, observedAt: .seconds(7))
			#expect(try await node.peer(named: "peer2")?.status == offline)

			peer.online = true
			peer.lastSeen = nil
			var upsert = MapResponse()
			upsert.peersChanged = [peer]
			try await fixture.apply(upsert, observedAt: .seconds(8))
			#expect(try await node.peer(named: "peer2")?.status == .online)
			peer.online = false
			full.peers = [peer]
			try await fixture.apply(full, observedAt: .seconds(9), replacing: true)
			let replacement = NodeStatus.offline(lastSeen: nil, observedAt: .seconds(9))
			#expect(try await node.peer(named: "peer2")?.status == replacement)
			try await fixture.apply(MapResponse(), observedAt: .seconds(10))
			#expect(try await node.peer(named: "peer2")?.status == replacement)
			await node.shutdown()
		}
	}
}

private actor NodePresenceFixture {
	let node: TailscaleNode
	let stack = UserspaceStack()
	var state = NetmapState()

	init(node: TailscaleNode) {
		self.node = node
	}

	func apply(
		_ response: MapResponse,
		observedAt: Duration,
		replacing: Bool = false
	) async throws {
		try state.apply(response, now: ControlTimestamp("2026-10-21T02:00:00Z"))
		await node.receive(
			ControlLifecycleUpdate(response: response, snapshot: state.snapshot, replacesPrevious: replacing),
			stack: stack,
			observedAt: observedAt
		)
	}
}
