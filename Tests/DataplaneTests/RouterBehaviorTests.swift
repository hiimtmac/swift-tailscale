// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Dataplane
import Testing
import Transport
import struct Tunnel.Packet

@Suite("Routing behavior beyond the three upstream examples")
struct RouterBehaviorTests {
	@Test("Destination extraction matches PacketMut, without imposing full header validation")
	func destinationExtraction() {
		// All version/IHL combinations and both minimum address lengths, including
		// IPv4 IHL < 5, missing options, and inconsistent total/payload lengths.
		for first in UInt8.min...UInt8.max {
			for length in 0...64 {
				var bytes = (0..<length).map { UInt8(truncatingIfNeeded: $0 * 37) }
				if length > 0 { bytes[0] = first }
				let actual = Packet.destination(bytes.span)
				if first >> 4 == 4, length >= 20 {
					#expect(actual == .v4(InlineArray { bytes[16 + $0] }))
				} else if first >> 4 == 6, length >= 40 {
					#expect(actual == .v6(InlineArray { bytes[24 + $0] }))
				} else {
					#expect(actual == nil)
				}
			}
		}
	}

	@Test("IPv6 default, more-specific drop and route replacement")
	func ipv6AndReplacement() {
		let destination: IPAddress = .v6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		var bytes = [UInt8](repeating: 0, count: 40)
		bytes[0] = 0x60
		for i in 0..<16 { bytes[24 + i] = destination[i] }
		var inbound = InboundOverlayRouter()
		var outbound = OutboundOverlayRouter()
		var incoming = Table<InboundOverlayRouter.Action>()
		var outgoing = Table<OutboundOverlayRouter.Action>()
		incoming.insert(IPPrefix(destination, length: 0), .toOverlay(OverlayTransportID(9)))
		outgoing.insert(IPPrefix(destination, length: 0), .wireguard(PeerID(7)))
		inbound.replaceRoutes(incoming)
		outbound.replaceRoutes(outgoing)
		#expect((inbound.route(packets([bytes]))).contents() == [OverlayTransportID(9): [bytes]])
		let sent = outbound.route(packets([bytes]))
		#expect((sent.toWireguard).contents() == [PeerID(7): [bytes]])
		#expect((sent.loopback).contents().isEmpty)
		var incomingDrop = inbound.replaceRoutes(Table())
		var outgoingDrop = outbound.replaceRoutes(Table())
		#expect(incomingDrop.count6 == 1)
		#expect(outgoingDrop.count6 == 1)
		#expect((inbound.route(packets([bytes]))).contents().isEmpty)
		let empty = outbound.route(packets([bytes]))
		#expect((empty.toWireguard).contents().isEmpty)
		incomingDrop.insert(IPPrefix(destination, length: 128), .drop)
		outgoingDrop.insert(IPPrefix(destination, length: 128), .drop)
		inbound.replaceRoutes(incomingDrop)
		outbound.replaceRoutes(outgoingDrop)
		#expect((inbound.route(packets([bytes]))).contents().isEmpty)
		let dropped = outbound.route(packets([bytes]))
		#expect((dropped.toWireguard).contents().isEmpty)
		#expect((dropped.loopback).contents().isEmpty)
	}

	@Test("Malformed packets are dropped; same-destination order and payloads survive grouping")
	func malformedAndOrdering() {
		var incoming = Table<InboundOverlayRouter.Action>()
		var outgoing = Table<OutboundOverlayRouter.Action>()
		incoming.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .toOverlay(OverlayTransportID(3)))
		outgoing.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .wireguard(PeerID(3)))
		var inbound = InboundOverlayRouter()
		var outbound = OutboundOverlayRouter()
		inbound.replaceRoutes(incoming)
		outbound.replaceRoutes(outgoing)
		let a = v4Packet([1, 2, 3, 4], "first")
		let b = v4Packet([1, 2, 3, 4], "second")
		let c = v4Packet([2, 3, 4, 5], "third")
		let inputs = [[], [0x45], [0x60], [UInt8](repeating: 0, count: 60), a, b, c]
		#expect((inbound.route(packets(inputs))).contents() == [OverlayTransportID(3): [a, b, c]])
		let sent = outbound.route(packets(inputs))
		#expect((sent.toWireguard).contents() == [PeerID(3): [a, b, c]])
		#expect((inbound.route(packets([]))).contents().isEmpty)
		let empty = outbound.route(packets([]))
		#expect((empty.toWireguard).contents().isEmpty && (empty.loopback).contents().isEmpty)
	}

	@Test("IPv4 and IPv6 decision keys stay distinct within one batch")
	func mixedFamilies() {
		let v4 = v4Packet([0, 0, 0, 1], "v4")
		var v6 = [UInt8](repeating: 0, count: 40)
		v6[0] = 0x60
		v6[39] = 1
		var routes = Table<OutboundOverlayRouter.Action>()
		routes.insert(IPPrefix(.v4([0, 0, 0, 1]), length: 32), .wireguard(PeerID(1)))
		routes.insert(
			IPPrefix(.v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]), length: 128),
			.wireguard(PeerID(2))
		)
		var router = OutboundOverlayRouter()
		router.replaceRoutes(routes)
		let result = router.route(packets([v4, v6, v4, v6]))
		#expect((result.toWireguard).contents() == [PeerID(1): [v4, v4], PeerID(2): [v6, v6]])
	}

	@Test(
		"Underlay groups by transport AND endpoint, retains empty mapped batches, and applies removal"
	)
	func underlayMerging() {
		let a = UnderlayDestination(transport: UnderlayTransportID(1), endpoint: "same")
		let b = UnderlayDestination(transport: UnderlayTransportID(2), endpoint: "same")
		let c = UnderlayDestination(transport: UnderlayTransportID(1), endpoint: "other")
		var router = OutboundUnderlayRouter<String>()
		router.routes = [PeerID(1): a, PeerID(2): a, PeerID(3): b, PeerID(4): c]
		var inputs = UniqueArray<PacketBatch<PeerID>>()
		for peer in 1...5 {
			inputs.append(
				PacketBatch(
					destination: PeerID(UInt32(peer)),
					packets: packets(peer == 4 ? [] : [[UInt8(peer)], [UInt8(peer + 10)]])
				)
			)
		}
		let result = router.route(inputs)
		#expect(result.contents() == [a: [[1], [11], [2], [12]], b: [[3], [13]], c: []])
		// The next stage owns the buffers after the routing container is consumed.
		let owned = result.takeBatches()
		#expect(owned.count == 3)
		var packetCount = 0
		for i in owned.indices { packetCount += batchContents(owned[i].packets).count }
		#expect(packetCount == 6)
		router.routes.removeValue(forKey: PeerID(1))
		var removed = UniqueArray<PacketBatch<PeerID>>()
		removed.append(PacketBatch(destination: PeerID(1), packets: packets([[1]])))
		#expect((router.route(removed)).contents().isEmpty)
		#expect((router.route(UniqueArray())).contents().isEmpty)
	}
}
