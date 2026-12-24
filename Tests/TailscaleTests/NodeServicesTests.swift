// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
@testable import ControlNative
@testable import DataplaneNative
import Netstack
import NIOCore
import Testing
import Transport
import TransportNative

import struct Disco.Endpoint

@testable import Control
@testable import Tailscale

@Suite("Ping, network report, rename and logout", .timeLimit(.minutes(1)))
struct NodeServicesTests {
	@Test("Ping maps the runtime's reply to the peer and its path")
	func ping() async throws {
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			await services.reply(.direct(Endpoint(address: .v4([192, 0, 2, 1]), port: 41641)))
			let direct = try await node.ping(IPAddress("100.64.0.2"))
			#expect(direct.peer.id == 2)
			#expect(try direct.path == .direct(SocketEndpoint(address: IPAddress("192.0.2.1"), port: 41641)))
			#expect(direct.latency == .milliseconds(12))
			await services.reply(.relay(region: 1))
			#expect(try await node.ping(IPAddress("::ffff:100.64.0.2")).path == .relay(region: 1))
			#expect(await services.pinged == [2, 2])
			await services.reply(nil)
			await #expect(throws: NodeError.timedOut) { try await node.ping(IPAddress("100.64.0.2")) }
			await #expect(throws: NodeError.nameNotFound) { try await node.ping(IPAddress("100.64.0.9")) }
		}
	}

	@Test("The current path maps the runtime's choice without pinging")
	func currentPath() async throws {
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			let peer = try #require(try await node.peer(tailnetIP: IPAddress("100.64.0.2")))
			await services.reply(.direct(Endpoint(address: .v4([192, 0, 2, 1]), port: 41641)))
			#expect(
				try await node.currentPath(to: peer)
					== .direct(SocketEndpoint(address: IPAddress("192.0.2.1"), port: 41641))
			)
			await services.reply(.relay(region: 7))
			#expect(try await node.currentPath(to: peer) == .relay(region: 7))
			await services.reply(nil)
			#expect(try await node.currentPath(to: peer) == nil)
			#expect(await services.pathQueries == [2, 2, 2])
			#expect(await services.pinged.isEmpty)
		}
	}

	@Test("The network report names regions from the DERP map")
	func report() async throws {
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			let report = try await node.networkReport()
			#expect(
				report.regions == [
					NetworkReport.RegionLatency(id: 1, code: "nyc", name: "New York", latency: .milliseconds(9)),
					NetworkReport.RegionLatency(id: 7, code: "", name: "", latency: .milliseconds(30)),
				]
			)
			#expect(report.homeRegion == 1)
			#expect(try report.publicEndpoint == SocketEndpoint(address: IPAddress("203.0.113.5"), port: 41641))
			#expect(report.ipv6)
		}
	}

	@Test("A rename before run changes the registration; while running it updates control")
	func rename() async throws {
		let early = try TailscaleNode(configuration: .init(hostname: "first"))
		try await early.setHostname("second")
		#expect(await early.configuration.hostname == "second")
		#expect(await early.configuration.registration.hostname == "second")
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			try await node.setHostname("renamed")
			#expect(await services.control.request.hostInfo?.hostname == "renamed")
			#expect(await node.configuration.hostname == "renamed")
		}
		await early.shutdown()
		await #expect(throws: NodeError.stopped) { try await early.setHostname("late") }
	}

	@Test("Preferences change in one step, and only changed settings reach the runtime or control")
	func preferences() async throws {
		let early = try TailscaleNode(configuration: .init(hostname: "first", acceptsSubnetRoutes: false))
		let edited = try await early.updatePreferences {
			$0.hostname = "second"
			$0.acceptsSubnetRoutes = true
		}
		#expect(edited == NodePreferences(hostname: "second", acceptsSubnetRoutes: true))
		#expect(await early.preferences == edited)
		#expect(await early.configuration.registration.hostname == "second")
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			let accepts = await node.preferences.acceptsSubnetRoutes
			try await node.updatePreferences { $0.acceptsSubnetRoutes = !accepts }
			#expect(await services.applied.map(\.acceptsSubnetRoutes) == [!accepts])
			#expect(await services.control.request.hostInfo?.hostname != "renamed")
			try await node.updatePreferences { _ in }
			try await node.updatePreferences { $0.hostname = "renamed" }
			#expect(await services.applied.count == 1)
			#expect(await services.control.request.hostInfo?.hostname == "renamed")
		}
		await early.shutdown()
		await #expect(throws: NodeError.stopped) { try await early.updatePreferences { $0.hostname = "late" } }
	}

	@Test("Concurrent preference changes leave control and the runtime with the last value")
	func concurrentPreferences() async throws {
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			try await withThrowingTaskGroup(of: Void.self) { group in
				for index in 0..<20 {
					group.addTask {
						try await node.updatePreferences {
							$0.hostname = "host-\(index)"
							$0.acceptsSubnetRoutes = index.isMultiple(of: 2)
						}
					}
				}
				try await group.waitForAll()
			}
			let final = await node.preferences
			#expect(await services.control.request.hostInfo?.hostname == final.hostname)
			#expect(await services.applied.last == final)
		}
	}

	@Test("A stopped node reports certificate eligibility as stopped, not as a control outage")
	func stoppedCertificateDomain() async throws {
		let node = try TailscaleNode()
		await node.shutdown()
		await #expect(throws: CertificateControlError.stopped) { try await node.certificateDomain("node.ts.net") }
	}

	@Test("Logout needs a running node and a control session; failure does not restart")
	func logoutFailures() async throws {
		let dormant = try TailscaleNode()
		await #expect(throws: NodeError.stopped) { try await dormant.logout() }
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			await #expect(throws: NodeError.controlUnavailable) { try await node.logout() }
			#expect(await services.restarts.isEmpty)
		}
	}

	@Test("A logout control refuses keeps control's reason; other failures keep their classes")
	func logoutErrors() {
		#expect(TailscaleNode.logoutError(.rejected("node is locked")) == .controlRejected("node is locked"))
		#expect(TailscaleNode.logoutError(.transport) == .controlUnavailable)
		#expect(TailscaleNode.logoutError(.invalidResponse) == .invalidControlResponse)
	}

	@Test("Forgetting a login clears the map and authorization until the next login")
	func forgetLogin() async throws {
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			await node.publishAuthorization(.authorized)
			#expect(try await node.authorization() == .authorized)
			await node.forgetLogin()
			#expect(await node.state.authorization == nil)
			var peers = await node.peerUpdates().makeAsyncIterator()
			#expect(try await peers.next() == [])
			await node.publishAuthorization(.interactiveRequired(url: "https://example.com/a/1"))
			#expect(try await node.authorization() == .interactiveRequired(url: "https://example.com/a/1"))
		}
	}

	@Test("Statistics add the running runtime's drops to those of replaced runtimes")
	func statistics() async throws {
		let dormant = try TailscaleNode()
		#expect(await dormant.statistics() == NodeStatistics())
		let services = try FakeServices()
		try await Self.withNode(services) { node async throws in
			await services.drop(3)
			#expect(await node.statistics().droppedInboundPackets == 3)
			await node.retire(services)
			#expect(await node.services == nil)
			let replacement = try FakeServices()
			await node.install(replacement)
			await replacement.drop(2)
			#expect(await node.statistics().droppedInboundPackets == 5)
			// A runtime that is no longer installed was already counted.
			await node.retire(services)
			#expect(await node.statistics().droppedInboundPackets == 5)
			#expect(await node.services === replacement)
		}
	}

	private static func withNode(
		_ services: FakeServices,
		_ body: @Sendable (TailscaleNode) async throws -> Void
	) async throws {
		let node = try TailscaleNode()
		let snapshot = try snapshot()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.install(services)
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			_ = try await node.selfNode()
			try await body(node)
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	private static func snapshot() throws -> NetmapSnapshot {
		let json = #"""
			{
			 "Node":{"ID":1,"StableID":"s1","Name":"me.example.ts.net.","Addresses":["100.64.0.1/32"]},
			 "Peers":[{"ID":2,"StableID":"s2","Name":"peer.example.ts.net.","Key":"nodekey:0202020202020202020202020202020202020202020202020202020202020202",
			  "Addresses":["100.64.0.2/32"]}],
			 "DERPMap":{"Regions":{"1":{"RegionID":1,"RegionCode":"nyc","RegionName":"New York"}}}
			}
			"""#
		var state = NetmapState()
		let bytes = Array(json.utf8)
		try state.apply(ControlJSON.decode(MapResponse.self, from: bytes.span), now: .zero)
		return state.snapshot
	}
}

extension TailscaleNode {
	fileprivate func install(_ services: any NodeServices) {
		self.services = services
	}
}

private actor FakeServices: NodeServices {
	nonisolated let control = ControlLifecycle(request: MapRequest())
	private var path: DiscoPingPath?
	private(set) var pinged: [Int64] = []
	private(set) var pathQueries: [Int64] = []
	private(set) var applied: [NodePreferences] = []
	private(set) var restarts: [NodeRestart] = []
	private var dropped: UInt64 = 0
	private let relayRemote: SocketAddress
	private let publicAddress: SocketAddress

	init() throws {
		relayRemote = try SocketAddress(ipAddress: "192.0.2.10", port: 443)
		publicAddress = try SocketAddress(ipAddress: "203.0.113.5", port: 41641)
	}

	func reply(_ path: DiscoPingPath?) {
		self.path = path
	}

	func ping(controlID: Int64, timeout: Duration) async throws(NodeError) -> DiscoPingReply? {
		pinged.append(controlID)
		return path.map { DiscoPingReply(request: 0, peer: .init(1), path: $0, latency: .milliseconds(12)) }
	}

	func apply(_ preferences: NodePreferences) async {
		applied.append(preferences)
	}

	nonisolated func advertiseServices(hash: String) {}
	nonisolated func publishPreferences() {}

	func currentPath(controlID: Int64) async throws(NodeError) -> DiscoPingPath? {
		pathQueries.append(controlID)
		return path
	}

	func networkMeasurement() async throws(NodeError) -> NodeNetworkMeasurement {
		let remote = relayRemote
		return NodeNetworkMeasurement(
			regions: [
				RegionLatency(latency: .milliseconds(9), id: 1, connectedRemote: remote),
				RegionLatency(latency: .milliseconds(30), id: 7, connectedRemote: remote),
			],
			homeRegion: 1,
			publicAddress: publicAddress,
			ipv6: true
		)
	}

	func restart(_ reason: NodeRestart) {
		restarts.append(reason)
	}

	func drop(_ count: UInt64) {
		dropped += count
	}

	func droppedInboundPackets() async -> UInt64 {
		dropped
	}
}
