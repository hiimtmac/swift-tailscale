// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exit-node selection in the runtime: Go v1.104.7 net/routemanager
// TestExitNodeGating and TestExitNodeBlackhole, with routes and sources
// checked together (RT1), and the published exit-route state.
import BART
@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Control
@testable import Dataplane

@Suite("Peer runtime exit-node routes")
struct PeerRuntimeExitTests {
	private static let public4 = try! IPAddressText("8.8.8.8").address
	private static let public6 = try! IPAddressText("2001:db8::1").address

	@Test("Only the selected exit peer routes and sources public addresses; switching moves both")
	func selection() async throws {
		let runtime = Self.runtime()
		let (first, second) = try Self.exitPeers()
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([first, second]))
		let firstID = try #require(await runtime.peerID(.stableID(first.stableId)))
		let secondID = try #require(await runtime.peerID(.stableID(second.stableId)))
		// Nothing selected: neither exit owns or receives public traffic.
		for address in [Self.public4, Self.public6] {
			#expect(await runtime.sourceOwner(address) == nil)
			#expect(await runtime.outboundAction(address) == nil)
		}
		#expect(await runtime.exitRoute == ExitRouteState())
		await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: first.stableId))
		for address in [Self.public4, Self.public6] {
			#expect(await runtime.sourceOwner(address) == firstID)
			#expect(await runtime.outboundAction(address) == .wireguard(firstID))
		}
		#expect(await runtime.exitRoute == ExitRouteState(stableID: first.stableId, ipv4: true, ipv6: true))
		// Each peer keeps its own addresses: longest-prefix match beats the /0.
		#expect(await runtime.sourceOwner(second.addresses[0].ip.address) == secondID)
		#expect(await runtime.outboundAction(second.addresses[0].ip.address) == .wireguard(secondID))
		await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: second.stableId))
		#expect(await runtime.sourceOwner(Self.public4) == secondID)
		#expect(await runtime.outboundAction(Self.public6) == .wireguard(secondID))
		#expect(await runtime.exitRoute.stableID == second.stableId)
		await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false))
		#expect(await runtime.sourceOwner(Self.public4) == nil)
		#expect(await runtime.outboundAction(Self.public4) == nil)
		#expect(await runtime.exitRoute == ExitRouteState())
	}

	@Test("TestExitNodeBlackhole: a missing, removed, offline or unreachable exit carries nothing")
	func blackhole() async throws {
		let runtime = Self.runtime(exitNodeID: "missing")
		var (exit, _) = try Self.exitPeers()
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		#expect(await runtime.outboundAction(Self.public4) == nil)
		#expect(await runtime.exitRoute == ExitRouteState(stableID: "missing"))
		await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: exit.stableId))
		// Selected without a relay or direct path: sources are owned, nothing is sent.
		let id = try #require(await runtime.peerID(.stableID(exit.stableId)))
		#expect(await runtime.sourceOwner(Self.public4) == id)
		#expect(await runtime.outboundAction(Self.public4) == nil)
		#expect(await runtime.exitRoute == ExitRouteState(stableID: exit.stableId))
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		#expect(await runtime.exitRoute == ExitRouteState(stableID: exit.stableId, ipv4: true, ipv6: true))
		// EX1: control reports it offline.
		exit.online = false
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		#expect(await runtime.sourceOwner(Self.public4) == nil)
		#expect(await runtime.outboundAction(Self.public4) == nil)
		#expect(await runtime.exitRoute == ExitRouteState(stableID: exit.stableId))
		exit.online = true
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		#expect(await runtime.outboundAction(Self.public4) == .wireguard(id))
		// Removal from the map withdraws everything; reappearance restores it.
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([]))
		#expect(await runtime.sourceOwner(Self.public4) == nil)
		#expect(await runtime.exitRoute == ExitRouteState(stableID: exit.stableId))
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		#expect(await runtime.exitRoute == ExitRouteState(stableID: exit.stableId, ipv4: true, ipv6: true))
		// Withdrawing route approval drops the /0s.
		exit.allowedIps = exit.addresses
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		#expect(await runtime.sourceOwner(Self.public6) == nil)
		#expect(await runtime.exitRoute == ExitRouteState(stableID: exit.stableId))
	}

	@Test("Subnet routes keep precedence over the exit node's default route")
	func subnetPrecedence() async throws {
		let runtime = Self.runtime(exitNodeID: "stable-0-2", acceptsSubnetRoutes: true)
		var (exit, router) = try Self.exitPeers()
		router.allowedIps = try router.addresses + [IPPrefixText("10.9.0.0/16")]
		try exit.allowedIps! += [IPPrefixText("10.0.0.0/8")]
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit, router]))
		let exitID = try #require(await runtime.peerID(.stableID(exit.stableId)))
		let routerID = try #require(await runtime.peerID(.stableID(router.stableId)))
		let covered = try IPAddressText("10.9.1.1").address
		#expect(await runtime.outboundAction(covered) == .wireguard(routerID))
		#expect(await runtime.sourceOwner(covered) == routerID)
		#expect(try await runtime.outboundAction(IPAddressText("10.1.1.1").address) == .wireguard(exitID))
		#expect(await runtime.outboundAction(Self.public4) == .wireguard(exitID))
	}

	@Test("Only the advertised family is routed through a single-family exit")
	func singleFamily() async throws {
		let runtime = Self.runtime(exitNodeID: "stable-0-2")
		var (exit, _) = try Self.exitPeers()
		exit.allowedIps = try exit.addresses + [IPPrefixText("0.0.0.0/0")]
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		#expect(await runtime.exitRoute == ExitRouteState(stableID: "stable-0-2", ipv4: true, ipv6: false))
		#expect(await runtime.outboundAction(Self.public6) == nil)
		#expect(await runtime.sourceOwner(Self.public6) == nil)
	}

	@Test("Observers receive the current exit route, then each change")
	func observation() async throws {
		let runtime = Self.runtime()
		let (exit, _) = try Self.exitPeers()
		await runtime.updateDERPTransports([1: UnderlayTransportID(7)])
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([exit]))
		let (stream, continuation) = AsyncStream<ExitRouteState>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await runtime.observeExitRoute { continuation.yield($0) }
				continuation.finish()
			}
			var states = stream.makeAsyncIterator()
			#expect(await states.next() == ExitRouteState())
			await runtime.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: exit.stableId))
			#expect(await states.next() == ExitRouteState(stableID: exit.stableId, ipv4: true, ipv6: true))
			group.cancelAll()
			try await group.waitForAll()
		}
		#expect(await runtime.exitRouteObserverCount == 0)
	}

	private static func runtime(
		exitNodeID: String? = nil,
		acceptsSubnetRoutes: Bool = false
	) -> PeerRuntime<DataplaneClock, NodePublicKey> {
		PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 },
			routePolicy: PeerRoutePolicy(acceptsSubnetRoutes: acceptsSubnetRoutes, exitNodeID: exitNodeID)
		)
	}

	private static func exitPeers() throws -> (Control::Node, Control::Node) {
		var first = try Control::Node.peerNode(2)
		first.allowedIps = try first.addresses + ["0.0.0.0/0", "::/0"].map(IPPrefixText.init)
		var second = try Control::Node.peerNode(3)
		second.allowedIps = try second.addresses + ["0.0.0.0/0", "::/0"].map(IPPrefixText.init)
		return (first, second)
	}
}
