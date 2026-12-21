// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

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

private let udp = UnderlayTransportID(1)
private let relay = UnderlayTransportID(2)
private let address = Endpoint(address: .v4([127, 0, 0, 1]), port: 1234)

@Suite("ts_runtime::disco / path_discoverer exchange")
struct DiscoExchangeTests {
	@Test("Ping echoes transaction and observed UDP endpoint; legacy zero node key is accepted")
	func ping() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		for legacy in [false, true] {
			let body =
				try legacy
				? [UInt8(1), 7] + Array(repeating: UInt8(2), count: 12)
				: DiscoExchangeTests.pingBody(node: peer.key)
			let output = try await DiscoExchangeTests.receive(body, from: key, to: publicKey, runtime: runtime)
			#expect(output.toPeers.batches.count == 1)
			#expect(output.toPeers.batches[0].destination.endpoint == .udp(address))
			let plaintext = try DiscoExchangeTests.openPacket(
				output.toPeers.batches[0].packets[0],
				using: key.privateKey
			)
			let pong = try Plaintext(plaintext.span).pong()
			#expect(pong.source == address)
			// A distinct transaction: the same one from this source would be suppressed (DX5).
			#expect(pong.transactionID[0] == (legacy ? 2 : 1))
		}
		// An unmapped relay transport cannot supply a trustworthy source region.
		let ignored = try await DiscoExchangeTests.receive(
			DiscoExchangeTests.pingBody(node: peer.key),
			from: key,
			to: publicKey,
			runtime: runtime,
			source: .relay(peer.key)
		)
		#expect(Bool(ignored.toPeers.batches.isEmpty))
	}

	@Test("Authenticated Disco/relay identities select the peer; Ping claims cannot override them")
	func identity() async throws {
		let key = DiscoKeyPair()
		let stranger = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let body = try DiscoExchangeTests.pingBody(node: peer.key)
		await #expect(throws: DiscoExchangeError.unknownPeer) {
			_ = try await DiscoExchangeTests.receive(body, from: stranger, to: publicKey, runtime: runtime)
		}
		let wrong = try DiscoExchangeTests.pingBody(node: NodePrivateKey().publicKey)
		let claimed = try await DiscoExchangeTests.receive(wrong, from: key, to: publicKey, runtime: runtime)
		#expect(claimed.toPeers.batches.count == 1)
		await #expect(throws: DiscoExchangeError.wrongPeer) {
			_ = try await DiscoExchangeTests.receive(
				body,
				from: key,
				to: publicKey,
				runtime: runtime,
				source: .relay(NodePrivateKey().publicKey)
			)
		}
		let original = try DiscoExchangeTests.seal(body, from: key, to: publicKey)
		var bytes = original.bytes.indices.map { original.bytes[$0] }
		bytes[80] ^= 1
		await #expect(throws: DiscoExchangeError.crypto(.authenticationFailed)) {
			_ = try await runtime.receiveDisco(
				Tunnel.Packet(bytes.span),
				from: .init(transport: udp, endpoint: .udp(address)),
				udpTransport: udp
			)
		}
	}

	@Test("Relay CallMeMaybe generates one authenticated UDP Ping per endpoint")
	func callMeMaybe() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		let node = NodePrivateKey()
		let nodeKey = node.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: node,
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let endpoints = [
			address,
			Endpoint(address: .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), port: 4321),
		]
		var body = UniqueArray<UInt8>(capacity: 38)
		try body.edit { output throws(WireError) in
			try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
		}
		let bytes = body.indices.map { body[$0] }
		let ignored = try await DiscoExchangeTests.receive(bytes, from: key, to: publicKey, runtime: runtime)
		#expect(Bool(ignored.toPeers.batches.isEmpty))
		let output = try await DiscoExchangeTests.receive(
			bytes,
			from: key,
			to: publicKey,
			runtime: runtime,
			source: .relay(peer.key)
		)
		#expect(output.toPeers.batches.count == 2)
		for i in 0..<2 {
			#expect(
				output.toPeers.batches[i].destination
					== UnderlayDestination<DiscoAddress>(transport: udp, endpoint: .udp(endpoints[i]))
			)
			let plaintext = try DiscoExchangeTests.openPacket(
				output.toPeers.batches[i].packets[0],
				using: key.privateKey
			)
			#expect(try Plaintext(plaintext.span).ping().nodeKey == nodeKey)
		}
		// These response pings are fire-and-forget in Rust; path selection is 10.11.
		#expect(await runtime.pendingDiscoProbeCount == 0)
		for malformed in [[UInt8(3), 1] + Array(bytes.dropFirst(2)), bytes + [0]] {
			let empty = try await DiscoExchangeTests.receive(
				malformed,
				from: key,
				to: publicKey,
				runtime: runtime,
				source: .relay(peer.key)
			)
			#expect(Bool(empty.toPeers.batches.isEmpty))
		}
	}

	@Test("CallMeMaybe skips link-local and repeated endpoints and caps the pings, as Go plus a bound")
	func callMeMaybeFiltering() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let linkLocal = Endpoint(address: .v6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), port: 41641)
		var endpoints = [address, linkLocal, address]
		for index in 0..<100 {
			endpoints.append(Endpoint(address: .v4([198, 51, 100, UInt8(index)]), port: 41641))
		}
		let bytes = try DiscoExchangeTests.callMeMaybeBody(endpoints)
		let output = try await DiscoExchangeTests.receive(
			bytes,
			from: key,
			to: publicKey,
			runtime: runtime,
			source: .relay(peer.key)
		)
		let destinations = output.toPeers.batches.indices.map { output.toPeers.batches[$0].destination.endpoint }
		#expect(destinations.count == 64)
		#expect(destinations.first == DiscoAddress.udp(address))
		#expect(!destinations.contains(DiscoAddress.udp(linkLocal)))
		#expect(Set(destinations).count == destinations.count)
	}

	static func callMeMaybeBody(_ endpoints: [Endpoint]) throws -> [UInt8] {
		var body = UniqueArray<UInt8>(capacity: 2 + endpoints.count * Endpoint.byteCount)
		try body.edit { output throws(WireError) in
			try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
		}
		return body.indices.map { body[$0] }
	}

	@Test("Pong matches authenticated peer and current transaction exactly once, using injected time")
	func transaction() async throws {
		let key = DiscoKeyPair()
		let other = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		let clock = PeerManualClock()
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		var stranger = try Control::Node.peerNode(3)
		stranger.discoKey = other.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer, stranger]))
		let id = try #require(await runtime.peerID(.controlID(2)))
		let ping = try await runtime.makeDiscoPing(to: id, endpoint: address)
		let plaintext = try CryptoBox.open(ping.bytes, using: key.privateKey)
		let transaction = try Plaintext(plaintext.span).ping().transactionID
		let body = try DiscoExchangeTests.pongBody(transaction: transaction)
		let sealedPong = try DiscoExchangeTests.seal(body, from: key, to: publicKey)
		var corrupted = sealedPong.bytes.indices.map { sealedPong.bytes[$0] }
		corrupted[corrupted.count - 1] ^= 1
		await #expect(throws: DiscoExchangeError.crypto(.authenticationFailed)) {
			_ = try await runtime.receiveDisco(
				Tunnel.Packet(corrupted.span),
				from: .init(transport: udp, endpoint: .udp(address)),
				udpTransport: udp
			)
		}
		#expect(await runtime.pendingDiscoProbeCount == 1)
		let wrong = try await DiscoExchangeTests.receive(body, from: other, to: publicKey, runtime: runtime)
		#expect(wrong.pongs.isEmpty)
		#expect(await runtime.pendingDiscoProbeCount == 1)
		await clock.advance(by: .milliseconds(17))
		// Rust correlates by peer+transaction, even if the reply arrives from another endpoint.
		let changedSource = Endpoint(address: .v4([127, 0, 0, 2]), port: 9876)
		let output = try await DiscoExchangeTests.receive(
			body,
			from: key,
			to: publicKey,
			runtime: runtime,
			source: .udp(changedSource)
		)
		#expect(output.pongs.count == 1)
		#expect(output.pongs.first?.peer == id)
		#expect(output.pongs.first?.endpoint == address)
		#expect(output.pongs.first?.latency == .milliseconds(17))
		#expect(output.pongs.first?.observedSource == address)
		#expect(await runtime.pendingDiscoProbeCount == 0)
		let replay = try await DiscoExchangeTests.receive(body, from: key, to: publicKey, runtime: runtime)
		#expect(replay.pongs.isEmpty)
		let next = try await runtime.makeDiscoPing(to: id, endpoint: address)
		let nextPlain = try CryptoBox.open(next.bytes, using: key.privateKey)
		let stale = try DiscoExchangeTests.pongBody(transaction: Plaintext(nextPlain.span).ping().transactionID)
		_ = try await runtime.makeDiscoPing(to: id, endpoint: address)
		let superseded = try await DiscoExchangeTests.receive(stale, from: key, to: publicKey, runtime: runtime)
		#expect(superseded.pongs.isEmpty)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([]))
		#expect(await runtime.pendingDiscoProbeCount == 0)
		await #expect(throws: DiscoExchangeError.unknownPeer) {
			_ = try await DiscoExchangeTests.receive(stale, from: key, to: publicKey, runtime: runtime)
		}
	}

	@Test("Classified batches isolate hostile packets and clear probes on key changes and shutdown")
	func lifecycleAndBatch() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let id = try #require(await runtime.peerID(.controlID(2)))
		_ = try await runtime.makeDiscoPing(to: id, endpoint: address)
		var packets = UniqueArray<Tunnel.Packet>()
		// The packet identifier dispatches this signature, but the exchange rejects its short wrapper.
		let truncated = Array("TS💬".utf8) + Array(repeating: UInt8(0), count: 32)
		packets.append(Tunnel.Packet(truncated.span))
		try packets.append(DiscoExchangeTests.seal([1, 0], from: key, to: publicKey))
		try packets.append(
			DiscoExchangeTests.seal(DiscoExchangeTests.pingBody(node: peer.key), from: key, to: publicKey)
		)
		let source = UnderlayDestination(transport: udp, endpoint: DiscoAddress.udp(address))
		var classified = try await runtime.processInbound(packets, from: source, unixTime: .zero)
		#expect(classified.disco.packets.count == 3)
		let result = try await runtime.receiveDisco(
			exchange(&classified.disco, with: ProtocolBatch(source: source)),
			udpTransport: udp
		)
		#expect(result.rejected == [.wire(.tooShort), .wire(.tooShort)])
		#expect(result.toPeers.batches.count == 1)
		#expect(await runtime.pendingDiscoProbeCount == 1)
		peer.discoKey = DiscoKeyPair().publicKey
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		#expect(await runtime.pendingDiscoProbeCount == 0)
		await #expect(throws: DiscoExchangeError.unknownPeer) {
			_ = try await DiscoExchangeTests.receive(
				DiscoExchangeTests.pingBody(node: peer.key),
				from: key,
				to: publicKey,
				runtime: runtime
			)
		}
		_ = try await runtime.makeDiscoPing(to: id, endpoint: address)
		try await runtime.configureDisco(key: DiscoKeyPair())
		#expect(await runtime.pendingDiscoProbeCount == 0)
		_ = try await runtime.makeDiscoPing(to: id, endpoint: address)
		await runtime.clearDiscoProbes(for: id)
		#expect(await runtime.pendingDiscoProbeCount == 0)
		_ = try await runtime.makeDiscoPing(to: id, endpoint: address)
		await runtime.shutdown()
		#expect(await runtime.pendingDiscoProbeCount == 0)
		await #expect(throws: DiscoExchangeError.unavailable) {
			_ = try await runtime.makeDiscoPing(to: id, endpoint: address)
		}
	}

	@Test("An application ping goes by DERP and endpoint; the first Pong answers it, not path discovery")
	func applicationPing() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		let clock = PeerManualClock()
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		peer.endpoints = try [SocketAddressText("127.0.0.1:1234")]
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		await runtime.updateDERPTransports([1: relay])
		let id = try #require(await runtime.peerID(.controlID(2)))
		let sent = PingDatagrams()
		let replies = Task {
			try await runtime.ping(id, transport: udp, timeout: .seconds(5)) { await sent.append($0) }
		}
		while await sent.count < 2 { await Task.yield() }
		let datagrams = await sent.values
		let destinations = datagrams.map(\.destination)
		let expected = [
			UnderlayDestination(transport: relay, endpoint: DiscoAddress.relay(peer.key)),
			UnderlayDestination(transport: udp, endpoint: DiscoAddress.udp(address)),
		]
		#expect(destinations == expected)
		let transaction = try DiscoExchangeTests.transaction(in: datagrams[0], openedWith: key)
		#expect(await runtime.pendingPingCount == 2)
		#expect(await runtime.pendingDiscoProbeCount == 0)
		await clock.advance(by: .milliseconds(17))
		// A ping reply is not path-discovery evidence.
		let counts = try await DiscoExchangeTests.replyCounts(
			DiscoExchangeTests.pongBody(transaction: transaction),
			from: key,
			to: publicKey,
			runtime: runtime,
			source: .relay(peer.key)
		)
		#expect(counts.pongs == 0 && counts.pingReplies == 1)
		let answer = try #require(try await replies.value)
		#expect(answer.path == .relay(region: 1))
		#expect(answer.latency == .milliseconds(17))
		#expect(answer.peer == id)
		#expect(await runtime.pendingPingCount == 0)
	}

	@Test("An unanswered application ping times out on the injected clock and releases its probes")
	func applicationPingTimeout() async throws {
		let key = DiscoKeyPair()
		let clock = PeerManualClock()
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: DiscoKeyPair())
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		await runtime.updateDERPTransports([1: relay])
		let id = try #require(await runtime.peerID(.controlID(2)))
		let reply = Task { try await runtime.ping(id, transport: udp, timeout: .seconds(5)) { _ in } }
		while await clock.pendingSleepCount == 0 { await Task.yield() }
		await clock.advance(by: .seconds(5))
		#expect(try await reply.value == nil)
		#expect(await runtime.pendingPingCount == 0)
		// Without a Disco key there is nothing to ping.
		peer.discoKey = DiscoPublicKey(bytes: .init(repeating: 0))
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let unkeyed = try #require(await runtime.peerID(.controlID(2)))
		#expect(try await runtime.ping(unkeyed, transport: udp, timeout: .seconds(5)) { _ in } == nil)
	}
}

private actor PingDatagrams {
	var values: [PathDiscoveryDatagram] = []
	var count: Int { values.count }
	func append(_ datagram: PathDiscoveryDatagram) { values.append(datagram) }
}

extension DiscoExchangeTests {
	fileprivate static func seal(
		_ body: [UInt8],
		from key: borrowing DiscoKeyPair,
		to recipient: DiscoPublicKey
	) throws -> Tunnel.Packet {
		let encrypted = try CryptoBox.seal(body.span, to: recipient, using: key)
		return Tunnel.Packet(encrypted.span)
	}

	fileprivate static func openPacket(
		_ packet: borrowing Tunnel.Packet,
		using key: borrowing DiscoPrivateKey
	) throws -> [UInt8] {
		try CryptoBox.open(packet.bytes, using: key)
	}

	fileprivate static func pingBody(
		node: NodePublicKey,
		transaction: UInt8 = 1
	) throws -> [UInt8] {
		var body = UniqueArray<UInt8>(capacity: 46)
		try body.edit { output throws(WireError) in
			try Ping(transactionID: .init(repeating: transaction), nodeKey: node, padding: .init())
				.write(to: &output)
		}
		return body.indices.map { body[$0] }
	}

	fileprivate static func pongBody(transaction: InlineArray<12, UInt8>) throws -> [UInt8] {
		var body = UniqueArray<UInt8>(capacity: 32)
		try body.edit { output throws(WireError) in
			try Pong(transactionID: transaction, source: address).write(to: &output)
		}
		return body.indices.map { body[$0] }
	}

	fileprivate static func transaction(
		in datagram: PathDiscoveryDatagram,
		openedWith key: borrowing DiscoKeyPair
	) throws -> InlineArray<12, UInt8> {
		let sealed = Array(datagram.payload.readableBytesView)
		let opened = try CryptoBox.open(sealed.span, using: key.privateKey)
		return try Plaintext(opened.span).ping().transactionID
	}

	fileprivate static func replyCounts(
		_ body: [UInt8],
		from key: borrowing DiscoKeyPair,
		to local: DiscoPublicKey,
		runtime: PeerRuntime<PeerManualClock, DiscoAddress>,
		source: DiscoAddress
	) async throws -> (pongs: Int, pingReplies: Int) {
		let output = try await receive(body, from: key, to: local, runtime: runtime, source: source)
		return (output.pongs.count, output.pingReplies.count)
	}

	fileprivate static func receive(
		_ body: [UInt8],
		from key: borrowing DiscoKeyPair,
		to local: DiscoPublicKey,
		runtime: PeerRuntime<PeerManualClock, DiscoAddress>,
		source: DiscoAddress = .udp(address)
	) async throws -> DiscoExchangeResult {
		try await runtime.receiveDisco(
			DiscoExchangeTests.seal(body, from: key, to: local),
			from: UnderlayDestination(transport: source.isRelay ? relay : udp, endpoint: source),
			udpTransport: udp
		)
	}
}

extension DiscoExchangeTests {
	@Test("Agreements are cached per configured Disco key and released on removal and rekey (DX3)")
	func sharedKeyCache() async throws {
		let key = DiscoKeyPair()
		let other = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		var second = try Control::Node.peerNode(3)
		second.discoKey = other.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer, second]))
		#expect(await runtime.discoSharedKeyCount == 0)
		// Unknown senders are rejected before any agreement is computed or cached.
		await #expect(throws: DiscoExchangeError.unknownPeer) {
			_ = try await DiscoExchangeTests.receive(
				DiscoExchangeTests.pingBody(node: peer.key),
				from: DiscoKeyPair(),
				to: publicKey,
				runtime: runtime
			)
		}
		#expect(await runtime.discoSharedKeyCount == 0)
		for transaction in UInt8(1)...3 {
			let output = try await DiscoExchangeTests.receive(
				DiscoExchangeTests.pingBody(node: peer.key, transaction: transaction),
				from: key,
				to: publicKey,
				runtime: runtime
			)
			let plaintext = try DiscoExchangeTests.openPacket(
				output.toPeers.batches[0].packets[0],
				using: key.privateKey
			)
			#expect(try Plaintext(plaintext.span).pong().transactionID[0] == transaction)
		}
		#expect(await runtime.discoSharedKeyCount == 1)
		// A forged box naming the configured peer fails against the cached agreement.
		let forger = DiscoKeyPair()
		let original = try DiscoExchangeTests.seal(
			DiscoExchangeTests.pingBody(node: peer.key, transaction: 4),
			from: forger,
			to: publicKey
		)
		var forged = original.bytes.indices.map { original.bytes[$0] }
		let claimed = key.publicKey
		for i in 0..<32 { forged[6 + i] = claimed.bytes[i] }
		await #expect(throws: DiscoExchangeError.crypto(.authenticationFailed)) {
			_ = try await runtime.receiveDisco(
				Tunnel.Packet(forged.span),
				from: .init(transport: udp, endpoint: .udp(address)),
				udpTransport: udp
			)
		}
		#expect(await runtime.discoSharedKeyCount == 1)
		let secondID = try #require(await runtime.peerID(.controlID(3)))
		_ = try await runtime.makeDiscoPing(to: secondID, endpoint: address)
		#expect(await runtime.discoSharedKeyCount == 2)
		// Rekeying one peer and removing the other releases both at this map.
		let rekey = DiscoKeyPair()
		peer.discoKey = rekey.publicKey
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		#expect(await runtime.discoSharedKeyCount == 0)
		await #expect(throws: DiscoExchangeError.unknownPeer) {
			_ = try await DiscoExchangeTests.receive(
				DiscoExchangeTests.pingBody(node: peer.key, transaction: 8),
				from: key,
				to: publicKey,
				runtime: runtime
			)
		}
		_ = try await DiscoExchangeTests.receive(
			DiscoExchangeTests.pingBody(node: peer.key, transaction: 9),
			from: rekey,
			to: publicKey,
			runtime: runtime
		)
		#expect(await runtime.discoSharedKeyCount == 1)
		// A new local key starts with an empty cache; shutdown drops it.
		try await runtime.configureDisco(key: DiscoKeyPair())
		#expect(await runtime.discoSharedKeyCount == 0)
		await runtime.shutdown()
		#expect(await runtime.discoSharedKeyCount == 0)
	}

	@Test("A discovery Pong over DERP yields no path evidence and keeps its probe pending (Go-informed DX4)")
	func relayedDiscoveryPong() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		let id = try #require(await runtime.peerID(.controlID(2)))
		let ping = try await runtime.makeDiscoPing(to: id, endpoint: address)
		let plaintext = try CryptoBox.open(ping.bytes, using: key.privateKey)
		let body = try DiscoExchangeTests.pongBody(transaction: Plaintext(plaintext.span).ping().transactionID)
		let relayed = try await DiscoExchangeTests.receive(
			body,
			from: key,
			to: publicKey,
			runtime: runtime,
			source: .relay(peer.key)
		)
		#expect(relayed.pongs.isEmpty)
		#expect(relayed.observations.isEmpty)
		#expect(await runtime.pendingDiscoProbeCount == 1)
		let direct = try await DiscoExchangeTests.receive(body, from: key, to: publicKey, runtime: runtime)
		#expect(direct.pongs.count == 1)
		#expect(direct.pongs.first?.transport == udp)
		#expect(await runtime.pendingDiscoProbeCount == 0)
	}

	@Test("A repeated UDP Ping from one source gets one Pong; state stays bounded (Go lastGotPingTxID, DX5)")
	func repeatedPing() async throws {
		let key = DiscoKeyPair()
		let local = DiscoKeyPair()
		let publicKey = local.publicKey
		var peer = try Control::Node.peerNode(2)
		peer.discoKey = key.publicKey
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: PeerManualClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: local)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		await runtime.updateDERPTransports([1: relay])
		let four = try DiscoExchangeTests.pingBody(node: peer.key, transaction: 4)
		let five = try DiscoExchangeTests.pingBody(node: peer.key, transaction: 5)
		let six = try DiscoExchangeTests.pingBody(node: peer.key, transaction: 6)
		let other = DiscoAddress.udp(Endpoint(address: .v4([127, 0, 0, 2]), port: 9876))
		func spoofed(_ index: Int) -> DiscoAddress {
			.udp(Endpoint(address: .v4([203, 0, 113, UInt8(index)]), port: 7000))
		}
		func answers(_ body: [UInt8], _ source: DiscoAddress) async throws -> Int {
			try await DiscoExchangeTests.answerCount(body, from: key, to: publicKey, runtime: runtime, source: source)
		}
		#expect(try await answers(four, .udp(address)) == 1)
		#expect(try await answers(four, .udp(address)) == 0)
		#expect(try await answers(five, .udp(address)) == 1)
		#expect(try await answers(five, other) == 1)
		// D10 relay Pings are not deduplicated, as Go deduplicates only UDP sources.
		#expect(try await answers(five, .relay(peer.key)) == 1)
		#expect(try await answers(five, .relay(peer.key)) == 1)
		let limit = DiscoExchange<PeerManualClock>.candidateLimit
		for index in 0..<(limit + 20) {
			#expect(try await answers(six, spoofed(index)) == 1)
		}
		#expect(await runtime.discoPingSourceCount == limit)
		// Remembered sources stay suppressed; one beyond the limit is answered again.
		#expect(try await answers(five, .udp(address)) == 0)
		#expect(try await answers(six, spoofed(0)) == 0)
		#expect(try await answers(six, spoofed(limit + 10)) == 1)
		#expect(await runtime.discoPingSourceCount == limit)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([]))
		#expect(await runtime.discoPingSourceCount == 0)
	}

	fileprivate static func answerCount(
		_ body: [UInt8],
		from key: borrowing DiscoKeyPair,
		to local: DiscoPublicKey,
		runtime: PeerRuntime<PeerManualClock, DiscoAddress>,
		source: DiscoAddress
	) async throws -> Int {
		// Bound before the member read: projecting `toPeers` from the noncopyable call result
		// crashes Apple Swift 6.4.2's release CopyPropagation once this is inlined into
		// `repeatedPing()` ("consuming post-dominance failure").
		let result = try await receive(body, from: key, to: local, runtime: runtime, source: source)
		return result.toPeers.batches.count
	}
}

// Go v1.106.3 magicsock: several nodes may hold one disco key (`nodesOfDisco`,
// `forEachEndpointWithDiscoKey`); tailscale-rs #578 found such tailnets.
extension DiscoExchangeTests {
	/// Two peers that control reports with the same disco key.
	private static func addSharedKeyPeers(
		key: DiscoPublicKey,
		to database: inout PeerDatabase
	) throws -> (first: Control::Node, second: Control::Node) {
		var first = try Control::Node.peerNode(2)
		first.discoKey = key
		var second = try Control::Node.peerNode(3)
		second.discoKey = key
		database.upsert(first)
		database.upsert(second)
		return (first, second)
	}

	@Test("A shared key's UDP Ping is a candidate for every owner; its node key names the sender (Go handlePingLocked)")
	func sharedKeyPing() throws {
		let remote = DiscoKeyPair()
		let local = DiscoKeyPair()
		let localPublic = local.publicKey
		var database = PeerDatabase()
		let (first, second) = try Self.addSharedKeyPeers(key: remote.publicKey, to: &database)
		let firstLookup = database.lookup(.nodeKey(first.key))
		let firstID = try #require(firstLookup)
		let secondLookup = database.lookup(.nodeKey(second.key))
		let secondID = try #require(secondLookup)
		#expect(database.lookup(.discoKey(remote.publicKey)) == nil)
		var exchange = DiscoExchange(key: local, nodeKey: NodePrivateKey().publicKey, clock: PeerManualClock())
		// A node key that holds the disco key names the sender; any other names no one.
		for (claimed, sender, transaction) in [
			(second.key, Optional(secondID), UInt8(1)),
			(NodePrivateKey().publicKey, nil, 2),
		] {
			var output = DiscoExchangeResult()
			try exchange.receive(
				Self.seal(Self.pingBody(node: claimed, transaction: transaction), from: remote, to: localPublic),
				from: .init(transport: udp, endpoint: .udp(address)),
				udpTransport: udp,
				relayRegion: nil,
				database: database,
				into: &output
			)
			#expect(output.toPeers.batches.count == 1)
			#expect(Set(output.observations.map(\.peer)) == [firstID, secondID])
			#expect(output.senders.map(\.peer) == (sender.map { [$0] } ?? []))
		}
		// DX5: the last transaction again from the same source gets no second Pong.
		var repeated = DiscoExchangeResult()
		try exchange.receive(
			Self.seal(Self.pingBody(node: second.key, transaction: 2), from: remote, to: localPublic),
			from: .init(transport: udp, endpoint: .udp(address)),
			udpTransport: udp,
			relayRegion: nil,
			database: database,
			into: &repeated
		)
		let unanswered = repeated.toPeers.batches.isEmpty
		#expect(unanswered)
	}

	@Test("A shared key's Pong reaches the owner that sent the transaction")
	func sharedKeyPong() throws {
		let remote = DiscoKeyPair()
		let local = DiscoKeyPair()
		let localPublic = local.publicKey
		var database = PeerDatabase()
		let (_, second) = try Self.addSharedKeyPeers(key: remote.publicKey, to: &database)
		let secondLookup = database.lookup(.nodeKey(second.key))
		let secondID = try #require(secondLookup)
		var exchange = DiscoExchange(key: local, nodeKey: NodePrivateKey().publicKey, clock: PeerManualClock())
		let probe = try exchange.ping(to: secondID, endpoint: address, database: database, discoveryRound: 1)
		let opened = try Self.openPacket(probe, using: remote.privateKey)
		let transaction = try Plaintext(opened.span).ping().transactionID
		var unknown = DiscoExchangeResult()
		try exchange.receive(
			Self.seal(Self.pongBody(transaction: .init(repeating: 9)), from: remote, to: localPublic),
			from: .init(transport: udp, endpoint: .udp(address)),
			udpTransport: udp,
			relayRegion: nil,
			database: database,
			into: &unknown
		)
		#expect(unknown.pongs.isEmpty && unknown.senders.isEmpty && unknown.observations.isEmpty)
		var output = DiscoExchangeResult()
		try exchange.receive(
			Self.seal(Self.pongBody(transaction: transaction), from: remote, to: localPublic),
			from: .init(transport: udp, endpoint: .udp(address)),
			udpTransport: udp,
			relayRegion: nil,
			database: database,
			into: &output
		)
		#expect(output.pongs.map(\.peer) == [secondID])
		#expect(output.senders.map(\.peer) == [secondID])
		#expect(output.observations.map(\.peer) == [secondID])
	}

	@Test("A relayed message under a shared key belongs to the relaying owner")
	func sharedKeyRelay() throws {
		let remote = DiscoKeyPair()
		let local = DiscoKeyPair()
		let localPublic = local.publicKey
		var database = PeerDatabase()
		let (first, _) = try Self.addSharedKeyPeers(key: remote.publicKey, to: &database)
		let firstLookup = database.lookup(.nodeKey(first.key))
		let firstID = try #require(firstLookup)
		var exchange = DiscoExchange(key: local, nodeKey: NodePrivateKey().publicKey, clock: PeerManualClock())
		let body = try Self.callMeMaybeBody([address])
		var output = DiscoExchangeResult()
		try exchange.receive(
			Self.seal(body, from: remote, to: localPublic),
			from: .init(transport: relay, endpoint: .relay(first.key)),
			udpTransport: udp,
			relayRegion: 1,
			database: database,
			into: &output
		)
		#expect(output.senders.map(\.peer) == [firstID])
		#expect(output.observations.isEmpty)
		// A relay that holds no such key is not one of the owners.
		#expect(throws: DiscoExchangeError.wrongPeer) {
			var ignored = DiscoExchangeResult()
			try exchange.receive(
				Self.seal(body, from: remote, to: localPublic),
				from: .init(transport: relay, endpoint: .relay(NodePrivateKey().publicKey)),
				udpTransport: udp,
				relayRegion: 1,
				database: database,
				into: &ignored
			)
		}
	}
}
