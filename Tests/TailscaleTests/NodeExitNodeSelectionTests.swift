// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
@testable import DataplaneNative
import Keys
import Netstack
import Testing
import TransportNative

@testable import Control
@testable import Tailscale

/// Selection through preferences and the effective state the node reports.
/// Go v1.104.7: TestConfigureExitNode (exit-node-id-via-prefs, Hostinfo
/// ExitNodeID), routemanager TestExitNodeBlackhole (an unresolved selection
/// stays requested), and local.go's ExitNodeStatus projection.
@Suite("Exit-node selection and effective state", .timeLimit(.minutes(1)))
struct NodeExitNodeSelectionTests {
	@Test("A startup selection is pending until the map and this runtime's routes apply")
	func startup() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "stable-2"
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(configuration, services: services, receive: false) { node in
			#expect(await node.exitNodeStatus.selection == .pending(stableID: "stable-2"))
			try await node.receive(.exitNodeFixture(), stack: UserspaceStack())
			#expect(await node.exitNodeStatus.selection == .pending(stableID: "stable-2"))
			// Another selection's routes never count.
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-5", ipv4: true, ipv6: true), from: services)
			#expect(await node.exitNodeStatus.selection == .pending(stableID: "stable-2"))
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-2", ipv4: true, ipv6: true), from: services)
			guard case .active(let route) = await node.exitNodeStatus.selection else {
				Issue.record("expected an active exit node")
				return
			}
			#expect(route.peer.stableID == "stable-2")
			#expect(route.ipv4 && route.ipv6)
			#expect(route.nameResolution == .unavailable)
			// A replaced runtime's late report is ignored.
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-2"), from: ExitFakeServices())
			#expect(await node.exitNodeStatus.selection.isActive)
		}
	}

	@Test(
		"Unavailable selections name the reason",
		arguments: [
			("missing", ExitNodeUnavailableReason.notInNetworkMap),
			("stable-4", .notOffered),
			("stable-expired", .expired),
			("stable-offline", .offline),
		]
	)
	func unavailable(id: String, reason: ExitNodeUnavailableReason) async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = id
		let services = ExitFakeServices()
		var snapshot = try NetmapSnapshot.exitNodeFixture()
		for (index, name) in [(6, "expired"), (7, "offline")] {
			var peer = snapshot.peers[5]!
			peer.id = Int64(index)
			peer.stableId = "stable-\(name)"
			peer.name = "\(name).example.ts.net."
			peer.key = NodePublicKey(bytes: .init(repeating: UInt8(index)))
			peer.addresses = try [IPPrefixText("100.64.0.\(index)/32")]
			peer.allowedIps = try peer.addresses + [IPPrefixText("0.0.0.0/0"), IPPrefixText("::/0")]
			peer.expired = name == "expired"
			peer.online = name == "offline" ? false : nil
			snapshot.peers[peer.id] = peer
		}
		try await ExitFakeServices.withNode(configuration, services: services, snapshot: snapshot) { node in
			await node.exitRouteChanged(ExitRouteState(stableID: id, ipv4: true, ipv6: true), from: services)
			#expect(await node.exitNodeStatus.selection == .unavailable(stableID: id, reason: reason))
		}
	}

	@Test("Only the families this node and the exit both have are active")
	func families() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "stable-3"
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(configuration, services: services) { node in
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-3", ipv4: true), from: services)
			guard case .active(let route) = await node.exitNodeStatus.selection else {
				Issue.record("expected an active IPv4 exit node")
				return
			}
			#expect(route.ipv4 && !route.ipv6)
			// This node without IPv4 cannot use an IPv4-only exit node.
			var snapshot = try NetmapSnapshot.exitNodeFixture()
			snapshot.node!.addresses = try [IPPrefixText("fd7a::1/128")]
			await node.receive(snapshot, stack: UserspaceStack())
			#expect(await node.exitNodeStatus.selection == .unavailable(stableID: "stable-3", reason: .notOffered))
		}
	}

	@Test("Switching and clearing apply routes, report Hostinfo.ExitNodeID and go pending first")
	func switching() async throws {
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(Tailscale::NodeConfiguration(), services: services) { node in
			#expect(await services.control.registrationHostInfo?.exitNodeId ?? "" == "")
			try await node.updatePreferences { $0.exitNodeID = "stable-2" }
			#expect(await services.applied.last?.selectedExitNodeID == "stable-2")
			#expect(await services.control.registrationHostInfo?.exitNodeId == "stable-2")
			#expect(await node.exitNodeStatus.selection == .pending(stableID: "stable-2"))
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-2", ipv4: true, ipv6: true), from: services)
			#expect(await node.exitNodeStatus.selection.isActive)
			try await node.updatePreferences { $0.exitNodeID = "stable-5" }
			// The old route state does not make the new selection active.
			#expect(await node.exitNodeStatus.selection == .pending(stableID: "stable-5"))
			#expect(await services.control.registrationHostInfo?.exitNodeId == "stable-5")
			try await node.updatePreferences { $0.exitNodeID = "" }
			#expect(await node.exitNodeStatus.selection == .off)
			#expect(await services.applied.last?.routePolicy.exitNodeID == nil)
			#expect(await services.control.registrationHostInfo?.exitNodeId == "")
			// "" and nil both select none; changing one to the other sends nothing.
			let applied = await services.applied.count
			try await node.updatePreferences { $0.exitNodeID = nil }
			#expect(await services.applied.count == applied)
		}
	}

	@Test("Presence and route withdrawal in a new map update the effective state")
	func mapChanges() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "stable-2"
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(configuration, services: services) { node in
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-2", ipv4: true, ipv6: true), from: services)
			var updates = await node.exitNodeStatusUpdates().makeAsyncIterator()
			#expect(try await updates.next()?.selection.isActive == true)
			var snapshot = try NetmapSnapshot.exitNodeFixture()
			snapshot.peers[2]!.online = false
			await node.receive(snapshot, stack: UserspaceStack())
			#expect(try await updates.next()?.selection == .unavailable(stableID: "stable-2", reason: .offline))
			snapshot.peers[2]!.online = true
			snapshot.peers[2]!.allowedIps = snapshot.peers[2]!.addresses
			await node.receive(snapshot, stack: UserspaceStack())
			#expect(try await updates.next()?.selection == .unavailable(stableID: "stable-2", reason: .notOffered))
			snapshot.peers[2] = nil
			await node.receive(snapshot, stack: UserspaceStack())
			#expect(try await updates.next()?.selection == .unavailable(stableID: "stable-2", reason: .notInNetworkMap))
		}
	}

	@Test("A runtime restart returns an active selection to pending")
	func restart() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "stable-2"
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(configuration, services: services) { node in
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-2", ipv4: true, ipv6: true), from: services)
			#expect(await node.exitNodeStatus.selection.isActive)
			await node.beginRestart()
			#expect(await node.exitNodeStatus.selection == .pending(stableID: "stable-2"))
			await node.endRestart()
		}
	}
}

extension ExitNodeSelection {
	var isActive: Bool {
		if case .active = self { return true }
		return false
	}
}

@Suite("Internet dials with an exit node selected", .timeLimit(.minutes(1)))
struct NodeInternetRouteTests {
	@Test("Internet dials fail at once while the selected exit node is unavailable")
	func unavailable() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "missing"
		try await ExitFakeServices.withNode(configuration, services: ExitFakeServices()) { node in
			let remote = try SocketEndpoint(address: IPAddress("192.0.2.1"), port: 80)
			do throws(SocketScopeError<Never>) {
				try await node.withTCPConnection(to: remote) { _ throws(Never) in }
				Issue.record("an internet dial succeeded without an exit node")
			} catch {
				#expect(error == .operation(.exitNodeUnavailable(.notInNetworkMap)))
			}
			// Tailnet destinations never use the default route.
			try await node.checkInternetRoute(to: IPAddress("100.64.0.2"))
			try await node.checkInternetRoute(to: IPAddress("fd7a::3"))
			await #expect(throws: NodeError.exitNodeUnavailable(.notInNetworkMap)) {
				try await node.checkInternetRoute(to: IPAddress("2001:db8::1"))
			}
		}
	}

	@Test("Accepted subnet routes keep precedence; unaccepted ones go to the exit node")
	func subnetPrecedence() async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = "missing"
		configuration.preferences.acceptsSubnetRoutes = false
		try await ExitFakeServices.withNode(configuration, services: ExitFakeServices()) { node in
			await #expect(throws: NodeError.exitNodeUnavailable(.notInNetworkMap)) {
				try await node.checkInternetRoute(to: IPAddress("10.1.2.5"))
			}
			try await node.updatePreferences { $0.acceptsSubnetRoutes = true }
			try await node.checkInternetRoute(to: IPAddress("10.1.2.5"))
		}
	}

	@Test("Off and pending selections never reject; an active exit rejects only an unrouted family")
	func states() async throws {
		let services = ExitFakeServices()
		try await ExitFakeServices.withNode(Tailscale::NodeConfiguration(), services: services) { node in
			try await node.checkInternetRoute(to: IPAddress("192.0.2.1"))
			try await node.updatePreferences { $0.exitNodeID = "stable-3" }
			try await node.checkInternetRoute(to: IPAddress("192.0.2.1"))
			await node.exitRouteChanged(ExitRouteState(stableID: "stable-3", ipv4: true), from: services)
			try await node.checkInternetRoute(to: IPAddress("192.0.2.1"))
			await #expect(throws: NodeError.exitNodeUnavailable(.notOffered)) {
				try await node.checkInternetRoute(to: IPAddress("2001:db8::1"))
			}
		}
	}
}
