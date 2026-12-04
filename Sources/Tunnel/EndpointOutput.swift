// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility

package struct PeerPacket: ~Copyable, Sendable {
	package let peer: PeerID
	package var packet: Packet

	package init(
		peer: PeerID,
		packet: consuming Packet
	) {
		self.peer = peer
		self.packet = packet
	}
}

package struct EndpointOutput: ~Copyable, Sendable {
	package var toPeers = UniqueArray<PeerPacket>()
	package var toLocal = UniqueArray<PeerPacket>()
	/// Cookie replies for the received batch's underlay sender (W8).
	package var toSource = UniqueArray<Packet>()

	package init() {}

	mutating func send(
		_ packet: consuming Packet,
		to peer: PeerID
	) {
		toPeers.append(PeerPacket(peer: peer, packet: packet))
	}

	mutating func deliver(
		_ packet: consuming Packet,
		from peer: PeerID
	) {
		if packet.count > 0 { toLocal.append(PeerPacket(peer: peer, packet: packet)) }
	}
}
