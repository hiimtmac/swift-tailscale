// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 ipn/ipnlocal/state_test.go: the ExpireKey and
// ExtendKey steps of TestStateMachine and the Start/Connect/Login/Expire case
// of TestEngineReconfigOnStateChange. tailscale-rs has no counterpart.
@testable import ControlNative
import PacketFilter
import PlatformFoundation
import Testing

@testable import Control
@testable import Tailscale

@Suite("ipn/ipnlocal state_test.go node key expiry")
struct SelfKeyExpiryTests {
	static let now = Duration.seconds(1_700_000_000)

	@Test("TestStateMachine: ExpireKey moves to keyExpired and blocks the dataplane; ExtendKey restores it")
	func expireThenExtend() throws {
		var expiry = SelfKeyExpiry()
		let authorized = try Self.update(selfExpiry: nil)
		let initial = expiry.apply(authorized, unixTime: Self.now)
		#expect(initial.change == nil)
		#expect(initial.dataplane.snapshot.peers.count == 3)

		let expired = expiry.apply(try Self.update(selfExpiry: Self.now - .seconds(60)), unixTime: Self.now)
		#expect(expired.change == .expired)
		#expect(expiry.expired)
		#expect(expired.dataplane.snapshot.peers.isEmpty, "Go: the engine is blocked")
		#expect(expired.node.snapshot.node?.expired == true)
		#expect(expired.node.snapshot.peers.count == 3, "Go keeps the network map")

		let extended = expiry.apply(try Self.update(selfExpiry: Self.now + .seconds(60)), unixTime: Self.now)
		#expect(extended.change == .extended(approved: true))
		#expect(!expiry.expired)
		#expect(extended.dataplane.snapshot.peers.count == 3, "Go: the engine is unblocked")
		#expect(extended.node.snapshot.node?.expired == false)
	}

	@Test("TestEngineReconfigOnStateChange: Start/Connect/Login/Expire has an empty dataplane configuration")
	func expiredDataplaneIsEmpty() throws {
		var expiry = SelfKeyExpiry()
		let result = expiry.apply(try Self.update(selfExpiry: Self.now - .seconds(60)), unixTime: Self.now)
		let snapshot = result.dataplane.snapshot
		#expect(snapshot.peers.isEmpty)
		#expect(snapshot.packetFilter.count == 0)
		#expect(snapshot.capabilityGrants == PeerCapabilityGrants())
		// The self node and relay map stay, so the node can recover without restarting.
		#expect(snapshot.node != nil)
		#expect(snapshot.derpMap != nil)
	}

	@Test("Go's keyExpired: a zero expiry never expires and the local clock decides, strictly before now")
	func expiryBoundary() throws {
		var local = Control::Node()
		#expect(!SelfKeyExpiry.isExpired(local, unixTime: Self.now))
		local.keyExpiry = try .unix(Self.now)
		#expect(!SelfKeyExpiry.isExpired(local, unixTime: Self.now), "Go: KeyExpiry.Before(now)")
		#expect(SelfKeyExpiry.isExpired(local, unixTime: Self.now + .nanoseconds(1)))
	}

	@Test("A repeated expired map publishes once; an unapproved extension needs approval again")
	func transitions() throws {
		var expiry = SelfKeyExpiry()
		let expired = try Self.update(selfExpiry: Self.now - .seconds(60))
		#expect(expiry.apply(expired, unixTime: Self.now).change == .expired)
		#expect(expiry.apply(expired, unixTime: Self.now).change == nil)
		let unapproved = try Self.update(selfExpiry: Self.now + .seconds(60), approved: false)
		#expect(expiry.apply(unapproved, unixTime: Self.now).change == .extended(approved: false))
		// A map without a self node changes nothing.
		var empty = MapResponse()
		empty.keepAlive = true
		let update = ControlLifecycleUpdate(response: empty, snapshot: NetmapSnapshot(), replacesPrevious: false)
		#expect(expiry.apply(update, unixTime: Self.now).change == nil)
	}

	@Test("The node publishes keyExpired as its authorization")
	func publishesKeyExpired() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.publishAuthorization(.authorized)
					await owner.publishAuthorization(.keyExpired)
					await owner.waitForStopRequest()
				}
			}
			for try await state in await node.stateUpdates() where state.authorization == .keyExpired { break }
			#expect(try await node.authorization() == .keyExpired)
		}
	}

	/// The node fixture's map with a packet filter, a relay map and the self key expiring at `selfExpiry`.
	static func update(
		selfExpiry: Duration?,
		approved: Bool = true
	) throws -> ControlLifecycleUpdate {
		var snapshot = try NetmapSnapshot.nodeTestFixture()
		var local = try #require(snapshot.node)
		local.keyExpiry = try selfExpiry.map(ControlTimestamp.unix) ?? .zero
		local.machineAuthorized = approved
		var response = MapResponse()
		response.node = local
		response.peers = Array(snapshot.peers.values)
		var rule = FilterRule()
		rule.srcIPs = [try SrcIP("*")]
		rule.dstPorts = [DstPort(ip: .wildcard, ports: PortRange(first: 0, last: 65_535))]
		response.packetFilter = [rule]
		response.derpMap = DerpMap()
		var state = NetmapState()
		try state.apply(response, now: .zero)
		snapshot = state.snapshot
		return ControlLifecycleUpdate(response: response, snapshot: snapshot, replacesPrevious: false)
	}
}

extension ControlTimestamp {
	fileprivate static func unix(_ time: Duration) throws -> Self {
		let seconds = time.components.seconds
		let date = Date(timeIntervalSince1970: Double(seconds))
		return try Self(date.formatted(.iso8601))
	}
}
