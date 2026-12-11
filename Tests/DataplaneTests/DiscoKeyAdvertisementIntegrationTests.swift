// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// DX6 through real WireGuard sessions between two peer runtimes.
import BART
import Compatibility
@testable import ControlNative
@testable import DataplaneNative
import Keys
import PacketFilter
import Testing
import Transport
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("Peer runtime TSMP disco key advertisements")
struct DiscoKeyAdvertisementIntegrationTests {
	static let origin = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: 1)
	/// The disco keys control reports; the runtimes use fresh ones, as after a restart.
	static let staleA = DiscoPublicKey(bytes: InlineArray(repeating: 0xa0))
	static let staleB = DiscoPublicKey(bytes: InlineArray(repeating: 0xb0))

	struct Pair {
		let a: PeerRuntime<DataplaneClock, Int>
		let b: PeerRuntime<DataplaneClock, Int>
		let discoA: DiscoPublicKey
		let discoB: DiscoPublicKey
		let idA: Transport::PeerID
		let idB: Transport::PeerID
	}

	static func pair(advertises: Bool = true) async throws -> Pair {
		let clock = DataplaneClock()
		let ka = NodePrivateKey()
		let kb = NodePrivateKey()
		var na = try Control::Node.peerNode(1)
		var nb = try Control::Node.peerNode(2)
		na.key = ka.publicKey
		nb.key = kb.publicKey
		na.discoKey = staleA
		nb.discoKey = staleB
		na.addresses = try [IPPrefixText("100.0.0.1/32")]
		nb.addresses = try [IPPrefixText("100.0.0.2/32")]
		na.allowedIps = nil
		nb.allowedIps = nil
		let a = PeerRuntime(
			key: ka,
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { _ in 1 },
			advertisesDiscoKeys: advertises
		)
		let b = PeerRuntime(
			key: kb,
			clock: clock,
			overlay: OverlayTransportID(2),
			relayEndpoint: { _ in 1 },
			advertisesDiscoKeys: advertises
		)
		let discoA = DiscoKeyPair()
		let discoB = DiscoKeyPair()
		let publicA = discoA.publicKey
		let publicB = discoB.publicKey
		try await a.configureDisco(key: discoA)
		try await b.configureDisco(key: discoB)
		await a.updateDERPTransports([1: UnderlayTransportID(7)])
		await b.updateDERPTransports([1: UnderlayTransportID(7)])
		let any = try Rule(
			src: SrcMatch(pfxs: [IPPrefixText("0.0.0.0/0").prefix]),
			protos: [.udp],
			dst: [DstMatch(ports: PortRange(first: 0, last: 65535), ips: [IPPrefixText("0.0.0.0/0").prefix])]
		)
		var forA = try NetmapSnapshot.runtimeSnapshot([nb], local: na)
		forA.packetFilter.insert("allow", rules: [any])
		var forB = try NetmapSnapshot.runtimeSnapshot([na], local: nb)
		forB.packetFilter.insert("allow", rules: [any])
		await a.apply(forA)
		await b.apply(forB)
		return try Pair(
			a: a,
			b: b,
			discoA: publicA,
			discoB: publicB,
			idA: #require(await b.peerID(.controlID(1))),
			idB: #require(await a.peerID(.controlID(2)))
		)
	}

	/// Runs a handshake from A carrying one UDP packet. Returns what B delivered.
	static func establish(_ pair: Pair) async throws -> [OverlayTransportID: [[UInt8]]] {
		var request = try await pair.a.processOutbound(packets([udpPacket()]), unixTime: .seconds(1))
		var response = try await pair.b.processInbound(
			DataplanePair.flatten(exchange(&request.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(2)
		)
		var transport = try await pair.a.processInbound(
			DataplanePair.flatten(exchange(&response.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(3)
		)
		var delivered = try await pair.b.processInbound(
			DataplanePair.flatten(exchange(&transport.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(4)
		)
		let local = delivered.toLocal.contents()
		_ = try await pair.a.processInbound(
			DataplanePair.flatten(exchange(&delivered.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(5)
		)
		return local
	}

	@Test("Both sides advertise their disco key at establishment; the peer applies it and never delivers it")
	func exchangeAdvertisements() async throws {
		let pair = try await Self.pair()
		let delivered = try await Self.establish(pair)
		#expect(delivered == [OverlayTransportID(2): [udpPacket()]])
		let atB = try #require(await pair.b.discoKeys(for: pair.idA))
		#expect(atB == PeerDiscoKeys(control: Self.staleA, tsmp: pair.discoA, tsmpActive: true))
		let atA = try #require(await pair.a.discoKeys(for: pair.idB))
		#expect(atA == PeerDiscoKeys(control: Self.staleB, tsmp: pair.discoB, tsmpActive: true))
		// Disco messages are now sealed to the advertised key.
		#expect(await pair.b.peerID(.discoKey(pair.discoA)) == pair.idA)
	}

	@Test("Zero-key and spoofed-source advertisements are dropped without changing keys")
	func rejected() async throws {
		let pair = try await Self.pair()
		_ = try await Self.establish(pair)
		let zero = try #require(
			TSMPDiscoKeyAdvertisement(
				source: .v4([100, 0, 0, 1]),
				destination: .v4([100, 0, 0, 2]),
				key: DiscoPublicKey(bytes: .init(repeating: 0))
			)
		)
		let spoofed = try #require(
			TSMPDiscoKeyAdvertisement(
				source: .v4([100, 0, 0, 9]),
				destination: .v4([100, 0, 0, 2]),
				key: DiscoPublicKey(bytes: .init(repeating: 0x5f))
			)
		)
		var sent = try await pair.a.processOutbound(packets([zero.packet, spoofed.packet]), unixTime: .seconds(6))
		let received = try await pair.b.processInbound(
			DataplanePair.flatten(exchange(&sent.toPeers, with: .init())),
			from: Self.origin,
			unixTime: .seconds(7)
		)
		#expect(Bool(received.toLocal.batches.isEmpty))
		#expect(await pair.b.discoKeys(for: pair.idA)?.active == pair.discoA)
	}

	@Test("A runtime that does not advertise neither sends nor applies advertisements")
	func disabled() async throws {
		let pair = try await Self.pair(advertises: false)
		let delivered = try await Self.establish(pair)
		#expect(delivered == [OverlayTransportID(2): [udpPacket()]])
		#expect(await pair.b.discoKeys(for: pair.idA) == PeerDiscoKeys(control: Self.staleA))
	}

	@Test("A TSMP ping is answered once through the tunnel, before the filter, and never delivered")
	func tsmpPing() async throws {
		let pair = try await Self.pair()
		_ = try await Self.establish(pair)
		let ping: [UInt8] = {
			var header: [UInt8] = [0x45, 0, 0, 29, 0x12, 0x34, 0, 0, 64, 99, 0, 0, 100, 0, 0, 1, 100, 0, 0, 2]
			var sum: UInt32 = 0
			for index in stride(from: 0, to: 20, by: 2) {
				sum += UInt32(header[index]) << 8 | UInt32(header[index + 1])
			}
			while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
			header[10] = UInt8(~UInt16(sum) >> 8)
			header[11] = UInt8(~UInt16(sum) & 0xff)
			return header + [UInt8(ascii: "p"), 1, 2, 3, 4, 5, 6, 7, 8]
		}()
		var sent = try await pair.a.processOutbound(packets([ping]), unixTime: .seconds(6))
		var answered = try await pair.b.processInbound(
			DataplanePair.flatten(exchange(&sent.toPeers, with: .init())),
			from: Self.origin,
			unixTime: .seconds(7)
		)
		// The filter admits only UDP; the ping is answered anyway and not delivered.
		#expect(Bool(answered.toLocal.batches.isEmpty))
		let replies = DataplanePair.flatten(exchange(&answered.toPeers, with: .init()))
		#expect(replies.count == 1)
	}
}
