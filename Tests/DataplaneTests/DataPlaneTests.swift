// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior tests for ts_dataplane::DataPlane (b44db0da2dc2), which has no upstream unit tests.
import BART
import Compatibility
import Keys
import PacketFilter
import RuntimeSupport
import Synchronization
import Testing
import Transport
@testable import TransportNative
package import Tunnel

@testable import Dataplane

/// Test underlays name peers by integer; each is its own handshake source.
extension Int: HandshakeSourceConvertible {
	package var handshakeSource: HandshakeSource {
		HandshakeSource(addressV6: InlineArray { $0 < 8 ? UInt8(truncatingIfNeeded: self >> (8 * $0)) : 0 }, port: 0)
	}
}

final class DataplaneClock: Clock {
	struct Instant: InstantProtocol {
		var offset: Duration

		func advanced(by duration: Duration) -> Self {
			Self(offset: offset + duration)
		}

		func duration(to other: Self) -> Duration {
			other.offset - offset
		}

		static func < (
			lhs: Self,
			rhs: Self
		) -> Bool {
			lhs.offset < rhs.offset
		}
	}
	let offset = Atomic<Duration>(.zero)
	var now: Instant { Instant(offset: offset.load(ordering: .relaxed)) }
	var minimumResolution: Duration { .nanoseconds(1) }

	func advance(to value: Duration) {
		offset.store(value, ordering: .relaxed)
	}

	func sleep(
		until deadline: Instant,
		tolerance: Duration?
	) async throws(CancellationError) {
		preconditionFailure("The synchronous dataplane dispatches explicitly")
	}
}

func udpPacket(
	ipv6: Bool = false,
	port: UInt16 = 80,
	source: UInt8 = 1
) -> [UInt8] {
	var bytes = [UInt8](repeating: 0, count: ipv6 ? 49 : 29)
	let offset = ipv6 ? 40 : 20
	bytes[0] = ipv6 ? 0x60 : 0x45
	bytes[ipv6 ? 5 : 3] = ipv6 ? 9 : 29
	bytes[ipv6 ? 6 : 9] = 17
	bytes[ipv6 ? 8 : 12] = ipv6 ? 0xfd : 100
	bytes[ipv6 ? 23 : 15] = source
	bytes[ipv6 ? 24 : 16] = ipv6 ? 0xfd : 100
	bytes[ipv6 ? 39 : 19] = 2
	bytes[offset + 2] = UInt8(port >> 8)
	bytes[offset + 3] = UInt8(truncatingIfNeeded: port)
	bytes[offset + 5] = 9
	bytes[offset + 8] = 0xab
	return bytes
}

struct DataplanePair: ~Copyable {
	let clock = DataplaneClock()
	var a: DataPlane<DataplaneClock, Int, BartFilter>
	var b: DataPlane<DataplaneClock, Int, BartFilter>
	let origin = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: 1)

	init() throws {
		let ka = NodePrivateKey()
		let kb = NodePrivateKey()
		let pa = ka.publicKey
		let pb = kb.publicKey
		a = DataPlane(key: ka, clock: clock, filter: BartFilter())
		b = DataPlane(key: kb, clock: clock, filter: BartFilter())
		a.wireguard.upsertPeer(PeerConfig(id: Tunnel.PeerID(1), key: pb, psk: .init(repeating: 0)))
		b.wireguard.upsertPeer(PeerConfig(id: Tunnel.PeerID(1), key: pa, psk: .init(repeating: 0)))
		var out = Table<OutboundOverlayRouter.Action>()
		out.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .wireguard(Transport::PeerID(1)))
		out.insert(IPPrefix(.v6(.init(repeating: 0)), length: 0), .wireguard(Transport::PeerID(1)))
		a.outboundOverlay.replaceRoutes(out)
		a.outboundUnderlay.routes[Transport::PeerID(1)] = origin
		b.outboundUnderlay.routes[Transport::PeerID(1)] = origin
		var incoming = Table<InboundOverlayRouter.Action>()
		incoming.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .toOverlay(OverlayTransportID(4)))
		incoming.insert(
			IPPrefix(.v6(.init(repeating: 0)), length: 0),
			.toOverlay(OverlayTransportID(4))
		)
		b.inboundOverlay.replaceRoutes(incoming)
		b.sourceOwners.insert(IPPrefix(.v4([100, 0, 0, 1]), length: 32), Transport::PeerID(1))
		b.sourceOwners.insert(
			IPPrefix(.v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), length: 128),
			Transport::PeerID(1)
		)
	}

	mutating func allow() throws {
		b.filter.insert(
			"udp",
			rules: [
				Rule(
					src: SrcMatch(pfxs: [
						IPPrefix(.v4([0, 0, 0, 0]), length: 0), IPPrefix(.v6(.init(repeating: 0)), length: 0),
					]),
					protos: [.udp],
					dst: [
						DstMatch(
							ports: PortRange(first: 80, last: 80),
							ips: [
								IPPrefix(.v4([0, 0, 0, 0]), length: 0),
								IPPrefix(.v6(.init(repeating: 0)), length: 0),
							]
						)
					]
				)
			]
		)
	}

	static func flatten(
		_ output: consuming PacketBatches<UnderlayDestination<Int>>
	) -> UniqueArray<
		Packet
	> {
		var batches = output.takeBatches()
		var result = UniqueArray<Packet>()
		for index in batches.indices {
			batches[index].packets.edit { result.append(moving: &$0) }
		}
		return result
	}

	mutating func exchange(_ bytes: [[UInt8]]) throws -> InboundResult<Int> {
		var sent = a.processOutbound(packets(bytes), unixTime: .seconds(1))
		var response = b.processInbound(
			Self.flatten(Swift::exchange(&sent.toPeers, with: PacketBatches())),
			from: origin,
			unixTime: .seconds(2)
		)
		var encrypted = a.processInbound(
			Self.flatten(Swift::exchange(&response.toPeers, with: PacketBatches())),
			from: origin,
			unixTime: .seconds(3)
		)
		return b.processInbound(
			Self.flatten(Swift::exchange(&encrypted.toPeers, with: PacketBatches())),
			from: origin,
			unixTime: .seconds(4)
		)
	}
}

@Suite("Dataplane assembly")
struct DataPlaneTests {
	@Test("Authenticated IPv4/IPv6 round trips remove zero padding", arguments: [false, true])
	func roundTrip(ipv6: Bool) throws {
		var pair = try DataplanePair()
		try pair.allow()
		let bytes = udpPacket(ipv6: ipv6)
		let result = try pair.exchange([bytes, bytes])
		#expect((result.toLocal).contents() == [OverlayTransportID(4): [bytes, bytes]])
		#expect(result.disco.packets.isEmpty && result.stun.packets.isEmpty)
	}

	@Test("Default deny, source ownership, port rules and malformed plaintext")
	func filters() throws {
		var pair = try DataplanePair()
		let denied = try pair.exchange([udpPacket()])
		#expect(Bool(denied.toLocal.batches.isEmpty))
		try pair.allow()
		var malformed = udpPacket()
		malformed[3] = 255
		let inputs = [udpPacket(source: 9), udpPacket(port: 81), malformed, udpPacket()]
		var sent = pair.a.processOutbound(packets(inputs), unixTime: .seconds(5))
		let received = pair.b.processInbound(
			DataplanePair.flatten(Swift::exchange(&sent.toPeers, with: PacketBatches())),
			from: pair.origin,
			unixTime: .seconds(6)
		)
		#expect((received.toLocal).contents() == [OverlayTransportID(4): [udpPacket()]])
		pair.b.sourceOwners.insert(IPPrefix(.v4([100, 0, 0, 1]), length: 32), Transport::PeerID(2))
		var other = pair.a.processOutbound(packets([udpPacket()]), unixTime: .seconds(7))
		let dropped = pair.b.processInbound(
			DataplanePair.flatten(Swift::exchange(&other.toPeers, with: PacketBatches())),
			from: pair.origin,
			unixTime: .seconds(8)
		)
		#expect(Bool(dropped.toLocal.batches.isEmpty))
	}

	@Test("Disco/STUN keep source metadata and malformed WireGuard is dropped")
	func demultiplex() throws {
		var pair = try DataplanePair()
		let disco = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + [UInt8](repeating: 0, count: 32)
		let stun: [UInt8] = [0, 1, 255, 255, 0x21, 0x12, 0xa4, 0x42] + [UInt8](repeating: 0, count: 12)
		let result = pair.b.processInbound(
			packets([disco, [], stun, [4, 0, 0, 0]]),
			from: pair.origin,
			unixTime: .zero
		)
		#expect(result.disco.source == pair.origin && result.stun.source == pair.origin)
		#expect(batchContents(result.disco.packets) == [disco])
		#expect(batchContents(result.stun.packets) == [stun])
		#expect(result.toLocal.batches.isEmpty && result.toPeers.batches.isEmpty)
	}

	@Test("Loopback bypasses encryption/filter and events use the injected clock")
	func loopbackAndTimers() throws {
		var pair = try DataplanePair()
		var routes = Table<OutboundOverlayRouter.Action>()
		routes.insert(IPPrefix(.v4([100, 0, 0, 2]), length: 32), .loopback(OverlayTransportID(3)))
		pair.b.outboundOverlay.replaceRoutes(routes)
		let bytes = udpPacket()
		let loopback = pair.b.processOutbound(packets([bytes]), unixTime: .zero)
		#expect((loopback.loopback).contents() == [OverlayTransportID(3): [bytes]])
		#expect(loopback.toPeers.batches.isEmpty && pair.b.nextDispatchRange == nil)
		let initial = pair.a.processOutbound(packets([bytes]), unixTime: .zero)
		#expect(initial.toPeers.batches.count == 1)
		let pending = pair.a.nextDispatchRange
		let deadline = try #require(pending)
		pair.clock.advance(to: deadline.end.offset)
		let retry = pair.a.processEvents(unixTime: .seconds(10))
		#expect(retry.batches.count == 1)
	}
}
