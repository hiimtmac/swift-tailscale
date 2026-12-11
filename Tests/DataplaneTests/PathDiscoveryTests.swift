// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral ports of ts_runtime::path_discoverer at b44db0da2dc2 (no upstream unit tests).
import BART
import Compatibility
@testable import DataplaneNative
import Disco
import Keys
import NIOCore
import Testing
import Transport
import Tunnel

import struct Disco.Endpoint

@testable import Control
@testable import Dataplane

let discoveryUDP = UnderlayTransportID(1)
let discoveryDERP = UnderlayTransportID(2)
let discoveryFast = Endpoint(address: .v4([192, 0, 2, 1]), port: 1001)
let discoverySlow = Endpoint(address: .v4([192, 0, 2, 2]), port: 1002)
let discoveryLocal = Endpoint(address: .v4([192, 0, 2, 3]), port: 1003)

actor DiscoveryTestPeer {
	let key = DiscoKeyPair()

	func node() throws -> Control::Node {
		var node = try Control::Node.peerNode(2)
		node.discoKey = key.publicKey
		node.addresses = try [IPPrefixText("100.0.0.2/32")]
		node.allowedIps = nil
		node.endpoints = try [
			SocketAddressText("192.0.2.1:1001"), SocketAddressText("192.0.2.2:1002"),
		]
		return node
	}

	func plaintext(_ packet: PathDiscoveryDatagram) throws -> [UInt8] {
		try CryptoBox.open(packet.payload.readableBytesUInt8Span, using: key.privateKey)
	}

	func pong(
		_ packet: PathDiscoveryDatagram,
		to recipient: DiscoPublicKey
	) throws -> [UInt8] {
		let bytes = try plaintext(packet)
		let ping = try Plaintext(bytes.span).ping()
		var body = UniqueArray<UInt8>(capacity: Pong.encodedSize)
		try body.edit { output throws(WireError) in
			try Pong(transactionID: ping.transactionID, source: discoveryLocal).write(to: &output)
		}
		let sealed = try CryptoBox.seal(body.span, to: recipient, using: key)
		return sealed.indices.map { sealed[$0] }
	}

	func callMeMaybe(to recipient: DiscoPublicKey) throws -> [UInt8] {
		let endpoints = [discoveryFast, discoverySlow]
		var body = try UniqueArray<UInt8>(
			capacity: CallMeMaybe.encodedSize(endpointCount: endpoints.count)
		)
		try body.edit { output throws(WireError) in
			try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
		}
		let sealed = try CryptoBox.seal(body.span, to: recipient, using: key)
		return sealed.indices.map { sealed[$0] }
	}
}

struct DiscoveryFixture {
	let clock: PeerManualClock
	let runtime: PeerRuntime<PeerManualClock, DiscoAddress>
	let remote: DiscoveryTestPeer
	let localKey: DiscoPublicKey
	let peer: Transport::PeerID

	static func make(
		endpoints: Bool = true,
		active: Bool = true
	) async throws -> Self {
		let clock = PeerManualClock()
		let local = DiscoKeyPair()
		let localKey = local.publicKey
		let remote = DiscoveryTestPeer()
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([remote.node()]))
		await runtime.updateDERPTransports([1: discoveryDERP])
		if endpoints {
			try await runtime.updateDiscoveryEndpoints([
				Control::Endpoint(address: SocketAddressText("192.0.2.3:1003"), type: .local)
			])
		}
		let peer = try #require(await runtime.peerID(.controlID(2)))
		if active { _ = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero) }
		return Self(clock: clock, runtime: runtime, remote: remote, localKey: localKey, peer: peer)
	}

	func step() async -> PathDiscoveryStep {
		await runtime.pathDiscoveryStep(transport: discoveryUDP)
	}

	func reply(
		_ packet: PathDiscoveryDatagram,
		from endpoint: Endpoint? = nil
	) async throws {
		let bytes = try await remote.pong(packet, to: localKey)
		_ = try await runtime.receiveDisco(
			Tunnel.Packet(bytes.span),
			from: .init(
				transport: discoveryUDP,
				endpoint: endpoint.map(DiscoAddress.udp) ?? packet.destination.endpoint
			),
			udpTransport: discoveryUDP
		)
	}

	/// The peer's Pong delivered through its DERP relay instead of UDP.
	func relayReply(_ packet: PathDiscoveryDatagram) async throws {
		let bytes = try await remote.pong(packet, to: localKey)
		let node = try await remote.node()
		_ = try await runtime.receiveDisco(
			Tunnel.Packet(bytes.span),
			from: .init(transport: discoveryDERP, endpoint: .relay(node.key)),
			udpTransport: discoveryUDP
		)
	}
}

@Suite("ts_runtime::path_discoverer", .timeLimit(.minutes(1)))
struct PathDiscoveryTests {
	@Test(
		"Only active peers with local endpoints probe; CallMeMaybe precedes deduplicated UDP candidates"
	)
	func prerequisites() async throws {
		let f = try await DiscoveryFixture.make(endpoints: false, active: false)
		var node = try await f.remote.node()
		node.endpoints.append(node.endpoints[0])
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		#expect(await f.step().packets.isEmpty)
		_ = try await f.runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
		#expect(await f.step().packets.isEmpty)
		try await f.runtime.updateDiscoveryEndpoints([
			Control::Endpoint(address: SocketAddressText("192.0.2.3:1003"), type: .local)
		])
		let step = await f.step()
		#expect(step.failures.isEmpty)
		#expect(step.packets.count == 3)
		#expect(step.packets.first?.destination.endpoint.isRelay == true)
		let bytes = try await f.remote.plaintext(#require(step.packets.first))
		let cmm = try Plaintext(bytes.span).callMeMaybe()
		#expect(cmm.count == 1)
		#expect(cmm[0] == discoveryLocal)
		#expect(await f.runtime.pendingDiscoProbeCount == 2)
		#expect(await f.step().packets.isEmpty)
	}

	@Test(
		"Lowest RTT publishes at the five-second boundary; failed refresh withdraws it (D9)"
	)
	func selectionExpiryRecovery() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let fast = try #require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		let slow = try #require(first.packets.first { $0.destination.endpoint == .udp(discoverySlow) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(fast)
		await f.clock.advance(by: .milliseconds(15))
		try await f.reply(slow)
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		await f.clock.advance(by: .milliseconds(4980))
		let second = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		#expect(second.packets.count == 3)
		await f.clock.advance(by: .seconds(5))
		let third = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		// Previous transactions cannot revive the expired route, even within a new round.
		try await f.reply(
			#require(second.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		)
		await f.clock.advance(by: .milliseconds(30))
		try await f.reply(
			#require(third.packets.first { $0.destination.endpoint == .udp(discoverySlow) })
		)
		await f.clock.advance(by: .milliseconds(4970))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoverySlow))
	}

	@Test(
		"Expired Pong is rejected before the delayed timer executes; missed intervals do not replay"
	)
	func lateResult() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let ping = try #require(first.packets.first { !$0.destination.endpoint.isRelay })
		await f.clock.advance(by: .seconds(23))
		try await f.reply(ping)
		let step = await f.step()
		#expect(step.packets.count == 3)
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		#expect(await f.step().packets.isEmpty)
		// Skip preserves the original 5-second phase: the next tick is 25, not 28.
		await f.clock.advance(by: .seconds(1))
		#expect(await f.step().packets.isEmpty)
		await f.clock.advance(by: .seconds(1))
		#expect(await f.step().packets.count == 3)
	}

	@Test(
		"Authenticated reply origins become candidates through 30 seconds; RTT belongs to the probed endpoint"
	)
	func seenEndpoint() async throws {
		let f = try await DiscoveryFixture.make()
		let initial = await f.step()
		let ping = try #require(
			initial.packets.first { $0.destination.endpoint == .udp(discoveryFast) }
		)
		let learned = Endpoint(
			address: .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
			port: 4321
		)
		try await f.reply(ping, from: learned)
		await f.clock.advance(by: .seconds(5))
		#expect(await f.step().packets.contains { $0.destination.endpoint == .udp(learned) })
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .seconds(25))
		#expect(await f.step().packets.contains { $0.destination.endpoint == .udp(learned) })
		await f.clock.advance(by: .seconds(5))
		#expect(await !f.step().packets.contains { $0.destination.endpoint == .udp(learned) })
	}

	@Test(
		"A direct path without a Pong for 6.5 s moves to DERP before the boundary; a heartbeat Pong restores it (Go-informed D13)"
	)
	func heartbeatTrust() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let fast = try #require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(fast)
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		// Three seconds later, the selected endpoint gets a heartbeat Ping; it is lost.
		await f.clock.advance(by: .seconds(3))
		let heartbeat = await f.step()
		#expect(heartbeat.packets.map(\.destination.endpoint) == [.udp(discoveryFast)])
		// The boundary keeps the path from the round's earlier success; its probes are lost.
		await f.clock.advance(by: .milliseconds(1995))
		#expect(await f.step().packets.count == 3)
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		// 6.5 s after the last Pong, traffic moves to DERP, before the next boundary.
		await f.clock.advance(by: .milliseconds(1504))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(1))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		// The withdrawn endpoint keeps its heartbeat; the first Pong restores the path at once.
		await f.clock.advance(by: .milliseconds(1495))
		let retry = await f.step()
		let ping = try #require(retry.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(ping)
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
	}

	@Test("Losing every discovery endpoint after a direct path leaves no past-due wakeup")
	func noSpinWithoutEndpoints() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let fast = try #require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(fast)
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		// Local endpoints disappear while STUN never answered; the next boundary
		// cannot start a round.
		await f.runtime.updateDiscoveryEndpoints([])
		await f.clock.advance(by: .seconds(5))
		_ = await f.step()
		let path = try #require(await f.runtime.pathPeers[f.peer])
		let deadline = await f.runtime.discoveryDeadline(for: f.peer, path: path)
		#expect(deadline > f.clock.now)
	}

	@Test("One lost heartbeat keeps a direct path that answers the next probe (Go-informed D13)")
	func heartbeatLoss() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let fast = try #require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(fast)
		_ = await f.step()
		await f.clock.advance(by: .seconds(3))
		#expect(await f.step().packets.count == 1)
		await f.clock.advance(by: .milliseconds(1995))
		let boundary = await f.step()
		let probe = try #require(boundary.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(probe)
		await f.clock.advance(by: .seconds(2))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
	}

	@Test(
		"A first successful Pong installs a direct path before the boundary (Go-informed); lower RTT and D9 stay at boundaries"
	)
	func promptFirstPath() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let fast = try #require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		let slow = try #require(first.packets.first { $0.destination.endpoint == .udp(discoverySlow) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(fast)
		// Rust waits for the next five-second boundary; the peer adopts at once.
		#expect(await f.step().packets.isEmpty)
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(15))
		try await f.reply(slow)
		#expect(await f.step().packets.isEmpty)
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(4980))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		// A generation without replies still withdraws the path (D9).
		await f.clock.advance(by: .seconds(5))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
	}

	@Test("A newly seen authenticated source is probed within the current round, once (Go-informed)")
	func promptSeenProbe() async throws {
		let f = try await DiscoveryFixture.make()
		let initial = await f.step()
		let ping = try #require(initial.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		// A reply from the probed endpoint itself needs no extra probe.
		try await f.reply(ping)
		#expect(await !f.step().packets.contains { !$0.destination.endpoint.isRelay })
		let translated = Endpoint(address: .v4([198, 51, 100, 7]), port: 40000)
		let slow = try #require(initial.packets.first { $0.destination.endpoint == .udp(discoverySlow) })
		try await f.reply(slow, from: translated)
		let prompt = await f.step()
		#expect(prompt.packets.count == 1)
		#expect(prompt.packets.first?.destination.endpoint == .udp(translated))
		#expect(await f.step().packets.isEmpty)
		#expect(f.clock.now.offset == .zero)
	}

	@Test("Removal and input replacement clear pending probes and selected paths atomically")
	func removal() async throws {
		let f = try await DiscoveryFixture.make()
		let step = await f.step()
		let ping = try #require(step.packets.first { !$0.destination.endpoint.isRelay })
		try await f.reply(ping)
		await f.clock.advance(by: .seconds(5))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryUDP)
		var changed = try await f.remote.node()
		changed.endpoints = try [SocketAddressText("192.0.2.9:9999")]
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([changed]))
		#expect(await f.runtime.pendingDiscoProbeCount == 0)
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		try await f.reply(ping)
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([]))
		#expect(await f.step().packets.isEmpty)
		#expect(await f.runtime.underlayRoute(f.peer) == nil)
	}

	@Test("Consecutive successful generations can change the lowest-RTT winner")
	func winnerChanges() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		await f.clock.advance(by: .milliseconds(5))
		try await f.reply(
			#require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		)
		await f.clock.advance(by: .milliseconds(15))
		try await f.reply(
			#require(first.packets.first { $0.destination.endpoint == .udp(discoverySlow) })
		)
		await f.clock.advance(by: .milliseconds(4980))
		let second = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(10))
		try await f.reply(
			#require(second.packets.first { $0.destination.endpoint == .udp(discoverySlow) })
		)
		await f.clock.advance(by: .milliseconds(20))
		try await f.reply(
			#require(second.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		)
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(4970))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoverySlow))
	}

	@Test("Low-order control key withdraws the direct path and keeps the WireGuard relay")
	func lowOrderControlFallback() async throws {
		let f = try await DiscoveryFixture.make()
		let initial = await f.step()
		let ping = try #require(initial.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		try await f.reply(ping)
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryUDP)
		#expect(await f.runtime.pendingDiscoProbeCount > 0)
		#expect(await f.runtime.discoSharedKeyCount == 1)

		var invalid = try await f.remote.node()
		invalid.discoKey = DiscoPublicKey(bytes: InlineArray { $0 == 0 ? 1 : 0 })
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([invalid]))
		#expect(await f.runtime.peerID(.controlID(2)) == f.peer)
		#expect(await f.runtime.underlayRoute(f.peer) == .init(transport: discoveryDERP, endpoint: .relay(invalid.key)))
		#expect(await f.runtime.pendingDiscoProbeCount == 0)
		#expect(await f.runtime.discoSharedKeyCount == 0)
		await #expect(throws: DiscoExchangeError.unknownPeer) { try await f.reply(ping) }
		#expect(await f.step().packets.isEmpty)

		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([f.remote.node()]))
		let restored = await f.step()
		let fresh = try #require(restored.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		try await f.reply(fresh)
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryUDP)
	}

	@Test("Missing peer keys defer probing; a usable replacement starts immediately")
	func missingKey() async throws {
		let f = try await DiscoveryFixture.make()
		var node = try await f.remote.node()
		node.discoKey = .init(bytes: .init(repeating: 0))
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		#expect(await f.step().packets.isEmpty)
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([f.remote.node()]))
		#expect(await f.step().packets.count == 3)
		#expect(f.clock.now.offset == .zero)
	}

	@Test(
		"CallMeMaybe assistance learns only authenticated reply origins, not unconfirmed advertisements"
	)
	func assistance() async throws {
		let f = try await DiscoveryFixture.make()
		var node = try await f.remote.node()
		node.endpoints = []
		try await f.runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		#expect(await f.step().packets.count == 1)
		let bytes = try await f.remote.callMeMaybe(to: f.localKey)
		let result = try await f.runtime.receiveDisco(
			Tunnel.Packet(bytes.span),
			from: .init(transport: discoveryDERP, endpoint: .relay(node.key)),
			udpTransport: discoveryUDP
		)
		#expect(result.toPeers.batches.count == 2)
		#expect(await f.runtime.pendingDiscoProbeCount == 0)
		let packet = PathDiscoveryDatagram(
			result.toPeers.batches[0].packets[0],
			to: result.toPeers.batches[0].destination
		)
		try await f.reply(packet)
		await f.clock.advance(by: .seconds(5))
		let next = await f.step()
		#expect(next.packets.contains { $0.destination.endpoint == .udp(discoveryFast) })
		#expect(!next.packets.contains { $0.destination.endpoint == .udp(discoverySlow) })
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
	}

	@Test(
		"Activity expiry clears routes and probes; new traffic creates a fresh discovery generation"
	)
	func inactivity() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let ping = try #require(first.packets.first { !$0.destination.endpoint.isRelay })
		try await f.reply(ping)
		await f.clock.advance(by: .seconds(5))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryUDP)
		await f.clock.advance(by: .seconds(40))
		await f.runtime.collectDiscoveryActivity()
		#expect(await f.runtime.activePeers.isEmpty)
		#expect(await f.runtime.pendingDiscoProbeCount == 0)
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		#expect(await f.step().packets.isEmpty)
		_ = try await f.runtime.processOutbound(packets([udpPacket()]), unixTime: .seconds(45))
		#expect(await f.step().packets.count == 3)
		try await f.reply(ping)
		await f.clock.advance(by: .seconds(5))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
	}
}

extension PeerRuntime {
	// Isolate the production activity collection from WireGuard retransmissions,
	// which legitimately extend outgoing activity in the handshake-only fixture.
	func collectDiscoveryActivity() {
		plane.activity.dispatch()
		changed()
	}
}

extension PathDiscoveryTests {
	@Test("A Pong relayed over DERP neither installs nor refreshes a direct UDP path (Go-informed DX4)")
	func relayedPong() async throws {
		let f = try await DiscoveryFixture.make()
		let first = await f.step()
		let fast = try #require(first.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.relayReply(fast)
		#expect(await f.step().packets.isEmpty)
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint.isRelay == true)
		#expect(await f.runtime.pendingDiscoProbeCount == 2)
		// The UDP reply to the same transaction still counts and installs the path (D12).
		try await f.reply(fast)
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryUDP)
		// A relayed heartbeat Pong does not extend D13 trust.
		await f.clock.advance(by: .seconds(3))
		let heartbeat = await f.step()
		let ping = try #require(heartbeat.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		await f.clock.advance(by: .milliseconds(5))
		try await f.relayReply(ping)
		await f.clock.advance(by: .milliseconds(1990))
		#expect(await f.step().packets.count == 3)
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(1504))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
		await f.clock.advance(by: .milliseconds(1))
		_ = await f.step()
		#expect(await f.runtime.underlayRoute(f.peer)?.endpoint.isRelay == true)
	}

	@Test("Learned sources are capped at 100 per peer until stale ones age out (DX5)")
	func seenLimit() async throws {
		let f = try await DiscoveryFixture.make()
		let initial = await f.step()
		let ping = try #require(initial.packets.first { $0.destination.endpoint == .udp(discoveryFast) })
		// One authenticated Pong, replayed from many spoofed sources.
		let bytes = try await f.remote.pong(ping, to: f.localKey)
		let limit = DiscoExchange<PeerManualClock>.candidateLimit
		func spoofed(_ index: Int) -> Endpoint {
			Endpoint(address: .v4([203, 0, 113, UInt8(index)]), port: 7000)
		}
		func replay(from index: Int) async throws {
			_ = try await f.runtime.receiveDisco(
				Tunnel.Packet(bytes.span),
				from: .init(transport: discoveryUDP, endpoint: .udp(spoofed(index))),
				udpTransport: discoveryUDP
			)
		}
		for index in 0..<(limit + 20) { try await replay(from: index) }
		let prompt = await f.step()
		#expect(prompt.packets.count == limit)
		#expect(!prompt.packets.contains { $0.destination.endpoint == .udp(spoofed(limit + 10)) })
		await f.clock.advance(by: .seconds(5))
		let boundary = await f.step()
		#expect(boundary.packets.count == 3 + limit)
		#expect(!boundary.packets.contains { $0.destination.endpoint == .udp(spoofed(limit + 10)) })
		// Once the learned sources are older than 30 s, a new source makes room for itself.
		await f.clock.advance(by: .seconds(26))
		try await replay(from: limit + 10)
		let later = await f.step()
		#expect(later.packets.count == 4)
		#expect(later.packets.contains { $0.destination.endpoint == .udp(spoofed(limit + 10)) })
	}
}
