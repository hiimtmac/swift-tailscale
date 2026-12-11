// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import Transport

package struct InboundResult<Address: Hashable>: ~Copyable {
	package var toLocal = PacketBatches<OverlayTransportID>()
	package var toPeers = PacketBatches<UnderlayDestination<Address>>()
	package var disco: ProtocolBatch<Address>
	package var stun: ProtocolBatch<Address>
	/// Disco keys peers advertised over TSMP in this batch (DX6).
	package var discoAdvertisements: [DiscoKeyAdvertisement] = []

	init(source: UnderlayDestination<Address>) {
		disco = ProtocolBatch(source: source)
		stun = ProtocolBatch(source: source)
	}
}
extension InboundResult: Sendable where Address: Sendable {}

/// A non-zero disco key a peer advertised inside its tunnel (DX6).
package struct DiscoKeyAdvertisement: Sendable, Equatable {
	package let peer: Transport::PeerID
	package let key: DiscoPublicKey

	package init(peer: Transport::PeerID, key: DiscoPublicKey) {
		self.peer = peer
		self.key = key
	}
}
