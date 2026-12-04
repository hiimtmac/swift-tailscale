// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Dataplane
import Keys
package import Transport
import Tunnel

extension PeerRuntime {
	/// The tunnel configuration for one peer, including the TSMP disco key
	/// advertisement sent when a session is established (DX6).
	func tunnelConfig(
		for node: Control::Node,
		id: Transport::PeerID
	) -> PeerConfig {
		PeerConfig(
			id: Tunnel::PeerID(id.rawValue),
			key: node.key,
			psk: presharedKey,
			hybrid: hybridHandshakes.uses(with: node),
			establishmentMessage: discoKeyAdvertisement(to: node)
		)
	}

	/// Go's `PriorityMessageForPeer`: our disco key from our first address in
	/// the family of the peer's first address, to that address. None for a
	/// WireGuard-only peer, before the disco key exists, or without a matching
	/// local address.
	func discoKeyAdvertisement(to node: Control::Node) -> [UInt8]? {
		guard advertisesDiscoKeys, !node.isWireguardOnly, let key = disco?.key.publicKey,
			let destination = node.addresses.first?.prefix.address,
			let source = localAddresses.first(where: { $0.isIPv4 == destination.isIPv4 })
		else { return nil }
		return TSMPDiscoKeyAdvertisement(source: source, destination: destination, key: key)?.packet
	}

	/// Rebuilds every tunnel peer's configuration after this node's disco key
	/// changes. Sessions are kept; only the next establishment sends the key.
	func reconfigureTunnelPeers() {
		database.forEachPeer { id, peer in
			plane.wireguard.upsertPeer(tunnelConfig(for: peer.node, id: id))
		}
	}

	/// A peer's control and TSMP-learned disco keys.
	package func discoKeys(for peer: Transport::PeerID) -> PeerDiscoKeys? {
		database.discoKeys(for: peer)
	}

	/// Go's `HandleDiscoKeyAdvertisement` for one authenticated advertisement.
	func learnDiscoKey(_ advertisement: DiscoKeyAdvertisement) {
		guard database.learnTSMPDiscoKey(advertisement.key, for: advertisement.peer) else { return }
		activeDiscoKeyChanged(advertisement.peer)
	}

	/// Go's `changedActiveDiscoLocked`: the peer's disco identity moved, so its
	/// outstanding probes are void and discovery runs again at once. The
	/// selected path stays, as Go keeps `bestAddr`, but is untrusted: data also
	/// goes to the relay until a Pong under the new key (Go's
	/// `trustBestAddrUntil = 0`). D13 still withdraws a path that never answers.
	func activeDiscoKeyChanged(_ peer: Transport::PeerID) {
		untrustedDiscoPeers.insert(peer)
		rebuildRoutes()
		disco?.clear(peer)
		if pathPeers[peer] != nil {
			pathPeers[peer]!.round = nil
			pathPeers[peer]!.probed = []
			pathPeers[peer]!.unprobed = []
			pathPeers[peer]!.nextProbe = clock.now
		}
		discoveryWake?.finish()
	}
}
