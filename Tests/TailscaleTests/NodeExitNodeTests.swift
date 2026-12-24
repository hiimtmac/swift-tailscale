// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exit-node discovery and selection on the public node. Candidates follow Go
// v1.104.7 ipnstate.PeerStatus.ExitNodeOption (tsaddr.ContainsExitRoutes);
// selection follows TestConfigureExitNode (exit-node-id-via-prefs and its
// Hostinfo.ExitNodeID).
@testable import ControlNative
@testable import DataplaneNative
import Keys
import Netstack
import Testing

@testable import Control
@testable import Tailscale

@Suite("Exit-node discovery and status", .timeLimit(.minutes(1)))
struct NodeExitNodeTests {
	@Test("Candidates are peers offering both default routes, with their presence")
	func candidates() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			#expect(await node.exitNodeStatus == ExitNodeStatus())
			let snapshot = try NetmapSnapshot.exitNodeFixture()
			await node.receive(snapshot, stack: UserspaceStack(), peerStatuses: [2: .online])
			let status = await node.exitNodeStatus
			// Peer 3 offers only 0.0.0.0/0, so Go does not list it; peer 4 offers neither.
			#expect(status.candidates.map(\.stableID) == ["stable-2", "stable-5"])
			#expect(status.candidates.first?.status == .online)
			#expect(status.selection == .off)
		}
	}

	@Test("Updates deliver the current status, then each change, and end when the node stops")
	func updates() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.exitNodeFixture()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.waitForStopRequest()
				}
			}
			// receive(_:stack:) applies maps only while the node runs.
			while await node.state.phase != .running { await Task.yield() }
			var updates = await node.exitNodeStatusUpdates().makeAsyncIterator()
			#expect(try await updates.next() == ExitNodeStatus())
			let stack = UserspaceStack()
			await node.receive(snapshot, stack: stack)
			#expect(try await updates.next()?.candidates.map(\.stableID) == ["stable-2", "stable-5"])
			// An unchanged map publishes nothing; a withdrawn route does.
			await node.receive(snapshot, stack: stack)
			var withdrawn = snapshot
			withdrawn.peers[5]!.allowedIps = withdrawn.peers[5]!.addresses
			await node.receive(withdrawn, stack: stack)
			#expect(try await updates.next()?.candidates.map(\.stableID) == ["stable-2"])
			await node.shutdown()
			#expect(try await updates.next() == nil)
			try await group.waitForAll()
		}
	}
}

@Suite("Exit-node selection through preferences", .timeLimit(.minutes(1)))
struct NodeExitNodePreferenceTests {
	@Test("A selection reaches the runtime's route policy and control's Hostinfo")
	func selection() async throws {
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(Tailscale::NodeConfiguration(), services: services) { node in
			#expect(await services.control.registrationHostInfo?.exitNodeId ?? "" == "")
			let updated = try await node.updatePreferences { $0.exitNodeID = "stable-2" }
			#expect(updated.exitNodeID == "stable-2")
			#expect(await node.preferences.exitNodeID == "stable-2")
			let expected = PeerRoutePolicy(
				acceptsSubnetRoutes: Tailscale::NodeConfiguration.defaultAcceptsSubnetRoutes,
				exitNodeID: "stable-2"
			)
			#expect(await services.applied.last?.routePolicy == expected)
			#expect(await services.control.registrationHostInfo?.exitNodeId == "stable-2")
			try await node.updatePreferences { $0.exitNodeID = "stable-5" }
			#expect(await services.applied.last?.routePolicy.exitNodeID == "stable-5")
			#expect(await services.control.registrationHostInfo?.exitNodeId == "stable-5")
			try await node.updatePreferences { $0.exitNodeID = "" }
			#expect(await services.applied.last?.routePolicy.exitNodeID == nil)
			#expect(await services.control.registrationHostInfo?.exitNodeId == "")
			// "" and nil both select none; changing one to the other applies nothing.
			let applied = await services.applied.count
			try await node.updatePreferences { $0.exitNodeID = nil }
			#expect(await services.applied.count == applied)
		}
	}

	@Test("A startup selection is the initial route policy; an empty ID selects none")
	func startup() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "stable-2"
		#expect(configuration.preferences.routePolicy.exitNodeID == "stable-2")
		configuration.preferences.exitNodeID = ""
		#expect(configuration.preferences.routePolicy.exitNodeID == nil)
	}
}

extension TailscaleNode {
	fileprivate func installExitServices(_ services: any NodeServices) {
		self.services = services
	}
}

actor ExitFakeServices: NodeServices {
	nonisolated let control = ControlLifecycle(request: MapRequest())
	private(set) var applied: [NodePreferences] = []

	func ping(controlID: Int64, timeout: Duration) async throws(NodeError) -> DiscoPingReply? { nil }
	func currentPath(controlID: Int64) async throws(NodeError) -> DiscoPingPath? { nil }
	func apply(_ preferences: NodePreferences) async { applied.append(preferences) }
	func networkMeasurement() async throws(NodeError) -> NodeNetworkMeasurement { throw .stopped }
	func restart(_ reason: NodeRestart) {}
	func droppedInboundPackets() async -> UInt64 { 0 }
	nonisolated func advertiseServices(hash: String) {}
	nonisolated func publishPreferences() {}

	/// Runs `body` with a node using these services and, unless `receive` is
	/// false, the exit-node fixture map.
	static func withNode(
		_ configuration: Tailscale::NodeConfiguration,
		services: ExitFakeServices,
		receive: Bool = true,
		snapshot: NetmapSnapshot? = nil,
		body: @Sendable (TailscaleNode) async throws -> Void
	) async throws {
		let node = try TailscaleNode(configuration: configuration)
		let snapshot = try snapshot ?? NetmapSnapshot.exitNodeFixture()
		// Names no tailnet route covers never reach the test host's resolver.
		await node.useHostAddressLookup { _ in nil }
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.installExitServices(services)
					if receive { await owner.receive(snapshot, stack: UserspaceStack()) }
					await owner.waitForStopRequest()
				}
			}
			while await node.services == nil { await Task.yield() }
			if receive { _ = try await node.selfNode() }
			try await body(node)
			await node.shutdown()
			try await group.waitForAll()
		}
	}
}

extension NetmapSnapshot {
	/// The node test fixture with peer 2 and a new peer 5 offering both default
	/// routes, and peer 3 offering only the IPv4 one.
	static func exitNodeFixture() throws -> NetmapSnapshot {
		var snapshot = try nodeTestFixture()
		try snapshot.peers[2]!.allowedIps! += [IPPrefixText("0.0.0.0/0"), IPPrefixText("::/0")]
		try snapshot.peers[3]!.allowedIps! += [IPPrefixText("0.0.0.0/0")]
		var exit = snapshot.peers[2]!
		exit.id = 5
		exit.stableId = "stable-5"
		exit.name = "peer5.example.ts.net."
		exit.key = NodePublicKey(bytes: .init(repeating: 5))
		exit.discoKey = DiscoPublicKey(bytes: .init(repeating: 5))
		exit.addresses = try [IPPrefixText("100.64.0.5/32"), IPPrefixText("fd7a::5/128")]
		exit.allowedIps = try exit.addresses + [IPPrefixText("::/0"), IPPrefixText("0.0.0.0/0")]
		snapshot.peers[5] = exit
		return snapshot
	}
}
