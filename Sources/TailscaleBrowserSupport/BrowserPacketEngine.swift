// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

import BART
import Control
import Dataplane
import DERP
import Keys
import PacketFilter
import RuntimeSupport
import Transport
import Tunnel

struct BrowserRelayPacket: Sendable {
	let peer: NodePublicKey
	let bytes: [UInt8]
}

struct BrowserPacketOutput: ~Copyable {
	var relay: [BrowserRelayPacket] = []
	var local = UniqueArray<Packet>()
}

// Browser assembly for the unchanged synchronous native dataplane. The first
// mode has one userspace interface and DERP routes only, with no direct paths.
@MainActor
final class BrowserPacketEngine<C: Clock<Duration>> {
	private struct Peer {
		let id: Transport::PeerID
		let key: NodePublicKey
	}
	private var plane: DataPlane<C, NodePublicKey, BartFilter>
	private var peers: [String: Peer] = [:]
	private var nextID: UInt32 = 1
	private let overlay = OverlayTransportID(1)
	private let relay = UnderlayTransportID(1)

	init(
		key: consuming NodePrivateKey,
		clock: C
	) {
		plane = DataPlane(key: key, clock: clock, filter: BartFilter())
	}

	var nextEvent: C.Instant? { plane.nextDispatchRange?.start }

	func apply(_ snapshot: NetmapSnapshot) {
		guard let local = snapshot.node else { return }
		// Preserve native first-claimant key handling and deterministic control-ID
		// order. Transport IDs are allocated independently of 64-bit control IDs.
		var claimed = Set<NodePublicKey>()
		let accepted = snapshot.peers.keys.sorted().compactMap { snapshot.peers[$0] }
			.filter { !$0.expired && !$0.isJailed && claimed.insert($0.key).inserted }
		let acceptedKeys = Dictionary(
			accepted.map { ($0.stableId, $0.key) },
			uniquingKeysWith: { first, _ in first }
		)
		for (stable, peer) in peers
		where acceptedKeys[stable] != peer.key {
			plane.wireguard.removePeer(Tunnel::PeerID(peer.id.rawValue))
			if acceptedKeys[stable] == nil { peers.removeValue(forKey: stable); plane.activity.remove(peer.id) }
		}
		var incoming = Table<InboundOverlayRouter.Action>()
		for prefix in local.allowedIps ?? local.addresses { incoming.insert(prefix.prefix, .toOverlay(overlay)) }
		plane.inboundOverlay.replaceRoutes(incoming)
		var outgoing = Table<OutboundOverlayRouter.Action>()
		var owners = Table<Transport::PeerID>()
		var underlay: [Transport::PeerID: UnderlayDestination<NodePublicKey>] = [:]
		for node in accepted {
			let peer: Peer
			if let existing = peers[node.stableId] {
				peer = Peer(id: existing.id, key: node.key)
			} else {
				guard nextID < UInt32.max else { continue }
				peer = Peer(id: Transport::PeerID(nextID), key: node.key)
				nextID += 1
			}
			peers[node.stableId] = peer
			plane.wireguard.upsertPeer(
				PeerConfig(
					id: Tunnel::PeerID(peer.id.rawValue),
					key: node.key,
					psk: InlineArray(repeating: 0),
					// The browser advertises the same capability version as the node.
					hybrid: HybridHandshakeSelection.advertising(.current).uses(with: node)
				)
			)
			for prefix in node.routes(under: BrowserPeerDirectory.routePolicy) {
				owners.insert(prefix, peer.id)
				outgoing.insert(prefix, .wireguard(peer.id))
			}
			underlay[peer.id] = UnderlayDestination(transport: relay, endpoint: node.key)
		}
		plane.sourceOwners = owners
		plane.outboundOverlay.replaceRoutes(outgoing)
		plane.outboundUnderlay.routes = underlay
		snapshot.packetFilter.copyRules(to: &plane.filter)
	}

	func allowsInboundTCP(
		from source: IPAddress,
		to destination: IPAddress,
		port: UInt16
	) -> Bool {
		plane.filter.matches(PacketInfo(src: source, dst: destination, ipProto: .tcp, port: port))
	}

	func outbound(
		_ packets: consuming UniqueArray<Packet>,
		unixTime: Duration
	) -> BrowserPacketOutput {
		var result = plane.processOutbound(packets, unixTime: unixTime)
		return Self.collect(relay: &result.toPeers, local: &result.loopback)
	}

	func inbound(
		_ bytes: [UInt8],
		source: NodePublicKey,
		unixTime: Duration
	) -> BrowserPacketOutput {
		var packets = UniqueArray<Packet>()
		packets.append(Packet(bytes.span))
		var result = plane.processInbound(
			packets,
			from: UnderlayDestination(transport: relay, endpoint: source),
			unixTime: unixTime
		)
		return Self.collect(relay: &result.toPeers, local: &result.toLocal)
	}

	func events(unixTime: Duration) -> BrowserPacketOutput {
		var relay = plane.processEvents(unixTime: unixTime)
		var local = PacketBatches<OverlayTransportID>()
		return Self.collect(relay: &relay, local: &local)
	}

	private static func snapshot(_ packet: borrowing Packet) -> [UInt8] {
		let bytes = packet.bytes
		return (0..<bytes.count).map { bytes[$0] }
	}

	private static func collect(
		relay: inout PacketBatches<UnderlayDestination<NodePublicKey>>,
		local: inout PacketBatches<OverlayTransportID>
	) -> BrowserPacketOutput {
		var result = BrowserPacketOutput()
		let wire = relay.takeBatches()
		relay = PacketBatches()
		for index in wire.indices {
			for position in wire[index].packets.indices {
				result.relay.append(
					BrowserRelayPacket(
						peer: wire[index].destination.endpoint,
						bytes: Self.snapshot(wire[index].packets[position])
					)
				)
			}
		}
		var plaintext = local.takeBatches()
		local = PacketBatches()
		for index in plaintext.indices {
			for position in plaintext[index].packets.indices {
				result.local.append(Packet.take(from: &plaintext[index].packets[position]))
			}
		}
		return result
	}
}
