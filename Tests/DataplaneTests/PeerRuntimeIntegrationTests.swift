// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Deterministic integration of control snapshots, runtime routes and encrypted traffic.
import BART
@testable import ControlNative
@testable import DataplaneNative
import Keys
import PacketFilter
import Testing
import Transport
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("Peer runtime encrypted integration")
struct PeerRuntimeIntegrationTests {
	@Test("Control grants and self/peer routes govern actual WireGuard delivery")
	func encryptedUpdates() async throws {
		let clock = DataplaneClock()
		let ka = NodePrivateKey()
		let kb = NodePrivateKey()
		var na = try Control::Node.peerNode(1)
		var nb = try Control::Node.peerNode(2)
		na.key = ka.publicKey
		nb.key = kb.publicKey
		na.addresses = try [IPPrefixText("100.0.0.1/32")]
		nb.addresses = try [IPPrefixText("100.0.0.2/32")]
		na.allowedIps = nil
		nb.allowedIps = nil
		let a = PeerRuntime(
			key: ka,
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { _ in 1 }
		)
		let b = PeerRuntime(
			key: kb,
			clock: clock,
			overlay: OverlayTransportID(2),
			relayEndpoint: { _ in 1 }
		)
		await a.updateDERPTransports([1: UnderlayTransportID(7)])
		await b.updateDERPTransports([1: UnderlayTransportID(7)])
		try await a.apply(NetmapSnapshot.runtimeSnapshot([nb], local: na))
		var snapshot = try NetmapSnapshot.runtimeSnapshot([na], local: nb)
		await b.apply(snapshot)
		let origin = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: 1)
		var request = try await a.processOutbound(packets([udpPacket()]), unixTime: .seconds(1))
		var response = try await b.processInbound(
			DataplanePair.flatten(exchange(&request.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(2)
		)
		var transport = try await a.processInbound(
			DataplanePair.flatten(exchange(&response.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(3)
		)
		let denied = try await b.processInbound(
			DataplanePair.flatten(exchange(&transport.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(4)
		)
		#expect(Bool(denied.toLocal.batches.isEmpty))
		let rule = Rule(
			src: SrcMatch(pfxs: [na.addresses[0].prefix]),
			protos: [.udp],
			dst: [DstMatch(ports: PortRange(first: 80, last: 80), ips: [nb.addresses[0].prefix])]
		)
		snapshot.packetFilter.insert("allow", rules: [rule])
		await b.apply(snapshot)
		var sent = try await a.processOutbound(
			packets([udpPacket(), udpPacket(port: 81), udpPacket(source: 9)]),
			unixTime: .seconds(5)
		)
		let accepted = try await b.processInbound(
			DataplanePair.flatten(exchange(&sent.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(6)
		)
		#expect((accepted.toLocal).contents() == [OverlayTransportID(2): [udpPacket()]])
		// A self-route change must take effect even when grants and session remain.
		snapshot.node!.allowedIps = []
		await b.apply(snapshot)
		var next = try await a.processOutbound(packets([udpPacket()]), unixTime: .seconds(7))
		let unrouted = try await b.processInbound(
			DataplanePair.flatten(exchange(&next.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(8)
		)
		#expect(Bool(unrouted.toLocal.batches.isEmpty))
		snapshot.node!.allowedIps = nil
		snapshot.packetFilter.remove("allow")
		await b.apply(snapshot)
		var last = try await a.processOutbound(packets([udpPacket()]), unixTime: .seconds(9))
		let revoked = try await b.processInbound(
			DataplanePair.flatten(exchange(&last.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(10)
		)
		#expect(Bool(revoked.toLocal.batches.isEmpty))
	}

	@Test("Merged control deltas and patches reach runtime; reconnect can replace with no peers")
	func controlDeltas() async throws {
		var state = NetmapState()
		var initial = MapResponse()
		initial.node = try Control::Node.peerNode(100)
		let peer = try Control::Node.peerNode(1)
		initial.peers = [peer]
		try state.apply(initial, now: .zero)
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DataplaneClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { $0 }
		)
		await runtime.apply(
			ControlLifecycleUpdate(response: initial, snapshot: state.snapshot, replacesPrevious: true)
		)
		let id = try #require(await runtime.peerID(.controlID(1)))
		var patch = PeerChange()
		patch.nodeId = 1
		patch.discoKey = try Control::Node.peerNode(2).discoKey
		patch.derpRegion = 7
		var delta = MapResponse()
		delta.peersChangedPatch = [patch]
		try state.apply(delta, now: .zero)
		await runtime.apply(
			ControlLifecycleUpdate(response: delta, snapshot: state.snapshot, replacesPrevious: false)
		)
		#expect(await runtime.peerID(.discoKey(peer.discoKey)) == nil)
		#expect(await runtime.peerID(.discoKey(patch.discoKey!)) == id)
		#expect(await runtime.peer(by: .id(id))?.homeDerp == 7)
		var removal = MapResponse()
		removal.peersRemoved = [1]
		try state.apply(removal, now: .zero)
		await runtime.apply(state.snapshot)
		#expect(await runtime.peerCount == 0)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		try await runtime.apply(
			ControlLifecycleUpdate(
				response: MapResponse(),
				snapshot: NetmapSnapshot.runtimeSnapshot([]),
				replacesPrevious: true
			)
		)
		#expect(await runtime.peerCount == 0)
	}
}
