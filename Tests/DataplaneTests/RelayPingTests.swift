// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference difference D10; Go magicsock.handlePingLocked at v1.90.0.
import BART
import Compatibility
@testable import DataplaneNative
import Disco
import Keys
import Testing
import Transport
import Tunnel

import struct Disco.Endpoint

@testable import Control
@testable import Dataplane

private let relayPingTransport = UnderlayTransportID(7)
private let relayPingUDP = UnderlayTransportID(1)

@Suite("Go-compatible DERP Ping replies (Rust difference D10)")
struct RelayPingTests {
	@Test(
		"Pong uses the receiving region, transaction and relay route",
		arguments: [UInt32(1), 21, 65_535],
		[false, true]
	)
	func reply(
		region: UInt32,
		legacy: Bool
	) async throws {
		let fixture = try await RelayPingFixture()
		await fixture.runtime.updateDERPTransports([
			region: relayPingTransport, 99: UnderlayTransportID(8),
		])
		let result = try await fixture.receive(fixture.ping(legacy: legacy))
		try fixture.check(result, region: UInt16(region))
		#expect(result.observations.isEmpty)
		#expect(result.pongs.isEmpty)
		#expect(await fixture.runtime.pendingDiscoProbeCount == 0)
		let peerID = try #require(await fixture.runtime.peerID(.controlID(fixture.peer.id)))
		#expect(await fixture.runtime.underlayRoute(peerID)?.transport == UnderlayTransportID(8))
	}

	@Test("Unknown, removed or unrepresentable receiving regions cannot fabricate a source")
	func regionLifecycle() async throws {
		let fixture = try await RelayPingFixture()
		for region in [UInt32(0), 65_536, .max] {
			await fixture.runtime.updateDERPTransports([region: relayPingTransport])
			let output = try await fixture.receive(fixture.ping())
			#expect(Bool(output.toPeers.batches.isEmpty))
		}
		await fixture.runtime.updateDERPTransports([21: relayPingTransport])
		try await fixture.check(fixture.receive(fixture.ping()), region: 21)
		await fixture.runtime.updateDERPTransports([:])
		let removed = try await fixture.receive(fixture.ping())
		#expect(Bool(removed.toPeers.batches.isEmpty))
		await fixture.runtime.updateDERPTransports([12: relayPingTransport])
		try await fixture.check(fixture.receive(fixture.ping()), region: 12)
	}

	@Test("Relay/node identity and authentication remain required")
	func authentication() async throws {
		let fixture = try await RelayPingFixture()
		await fixture.runtime.updateDERPTransports([21: relayPingTransport])
		await #expect(throws: DiscoExchangeError.wrongPeer) {
			_ = try await fixture.runtime.receiveDisco(
				fixture.ping(),
				from: .init(transport: relayPingTransport, endpoint: .relay(NodePrivateKey().publicKey)),
				udpTransport: relayPingUDP
			)
		}
		let valid = try fixture.ping()
		var bytes = valid.bytes.indices.map { valid.bytes[$0] }
		bytes[bytes.count - 1] ^= 1
		await #expect(throws: DiscoExchangeError.crypto(.authenticationFailed)) {
			_ = try await fixture.receive(Tunnel.Packet(bytes.span))
		}
		let unknown = DiscoKeyPair()
		let sealed = try CryptoBox.seal([UInt8(1), 0].span, to: fixture.localKey, using: unknown)
		await #expect(throws: DiscoExchangeError.unknownPeer) {
			_ = try await fixture.receive(Tunnel.Packet(sealed.span))
		}
	}

	@Test("Classified batch preserves good relay Ping beside hostile input")
	func batch() async throws {
		let fixture = try await RelayPingFixture()
		await fixture.runtime.updateDERPTransports([21: relayPingTransport])
		var incoming = UniqueArray<Tunnel.Packet>()
		try incoming.append(fixture.ping())
		// Keep the complete classified wrapper but corrupt its authenticated body.
		let valid = try fixture.ping()
		var tampered = valid.bytes.indices.map { valid.bytes[$0] }
		tampered[tampered.count - 1] ^= 1
		incoming.append(Tunnel.Packet(tampered.span))
		let source = UnderlayDestination(
			transport: relayPingTransport,
			endpoint: DiscoAddress.relay(fixture.peer.key)
		)
		var classified = try await fixture.runtime.processInbound(
			incoming,
			from: source,
			unixTime: .zero
		)
		let output = try await fixture.runtime.receiveDisco(
			exchange(&classified.disco, with: ProtocolBatch(source: source)),
			udpTransport: relayPingUDP
		)
		try fixture.check(output, region: 21)
		#expect(output.rejected == [.crypto(.authenticationFailed)])
		#expect(output.observations.isEmpty)
	}
}

private struct RelayPingFixture: ~Copyable {
	let remote: DiscoKeyPair
	let localKey: DiscoPublicKey
	let peer: Control::Node
	let runtime: PeerRuntime<PeerManualClock, DiscoAddress>

	init() async throws {
		let remote = DiscoKeyPair()
		let local = DiscoKeyPair()
		let localKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = remote.publicKey
		peer.homeDerp = 99  // Deliberately different from the receiving region.
		let runtime = PeerRuntime<PeerManualClock, DiscoAddress>(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { .relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		self.remote = remote
		self.localKey = localKey
		self.peer = peer
		self.runtime = runtime
	}

	func ping(legacy: Bool = false) throws -> Tunnel.Packet {
		if legacy {
			// Existing Go receive policy: nonzero version, transaction, no node key.
			let body = [UInt8(1), 7] + Array(repeating: UInt8(7), count: 12)
			let sealed = try CryptoBox.seal(body.span, to: localKey, using: remote)
			return Tunnel.Packet(sealed.span)
		}
		var body = UniqueArray<UInt8>(capacity: 46)
		try body.edit { output throws(WireError) in
			try Ping(transactionID: .init(repeating: 7), nodeKey: peer.key, padding: .init()).write(
				to: &output
			)
		}
		let sealed = try CryptoBox.seal(body.span, to: localKey, using: remote)
		return Tunnel.Packet(sealed.span)
	}

	func receive(_ packet: consuming Tunnel.Packet) async throws -> DiscoExchangeResult {
		try await runtime.receiveDisco(
			packet,
			from: .init(transport: relayPingTransport, endpoint: .relay(peer.key)),
			udpTransport: relayPingUDP
		)
	}

	func check(
		_ output: borrowing DiscoExchangeResult,
		region: UInt16
	) throws {
		try #require(output.toPeers.batches.count == 1)
		#expect(output.toPeers.batches[0].destination.transport == relayPingTransport)
		#expect(output.toPeers.batches[0].destination.endpoint == .relay(peer.key))
		try #require(output.toPeers.batches[0].packets.count == 1)
		let body = try open(output.toPeers.batches[0].packets[0])
		let pong = try Plaintext(body.span).pong()
		#expect((0..<12).allSatisfy { pong.transactionID[$0] == 7 })
		#expect(pong.source == Endpoint(address: .v4([127, 3, 3, 40]), port: region))
	}

	private func open(_ packet: borrowing Tunnel.Packet) throws -> [UInt8] {
		try CryptoBox.open(packet.bytes, using: remote.privateKey)
	}
}
