// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Transport

import Tunnel

/// Groups encrypted peer batches by the currently selected transport and endpoint.
/// Unmapped peers are dropped. Endpoint equality is supplied by the caller;
/// no closed list of address kinds or dynamically dispatched endpoint box is needed.
package struct OutboundUnderlayRouter<Endpoint: Hashable>: ~Copyable {
	package var routes: [Transport::PeerID: UnderlayDestination<Endpoint>] = [:]
	/// The relay route of each peer whose selected route is another path.
	/// Retried hybrid initiations are copied to it as well, after
	/// tailscale.com magicsock's `forceMirror`: a direct path's MTU may not
	/// carry the 1,348-byte initiation.
	package var mirrorRoutes: [Transport::PeerID: UnderlayDestination<Endpoint>] = [:]
	/// Peers whose direct path is untrusted since their disco key changed (DX6):
	/// every packet also goes to the relay, as Go magicsock sends to both
	/// `bestAddr` and DERP until a Pong restores `trustBestAddrUntil`.
	package var untrusted: Set<Transport::PeerID> = []

	package init() {}

	package func route(
		_ input: consuming UniqueArray<PacketBatch<Transport::PeerID>>
	) -> PacketBatches<UnderlayDestination<Endpoint>> {
		var batches = consume input
		var result = PacketBatches<UnderlayDestination<Endpoint>>()
		for index in batches.indices {
			let peer = batches[index].destination
			guard let destination = routes[peer] else { continue }
			if !untrusted.isEmpty, untrusted.contains(peer), let mirror = mirrorRoutes[peer], mirror != destination {
				for position in batches[index].packets.indices {
					result.append(batches[index].packets[position].copy(), to: mirror)
				}
			}
			result.append(exchange(&batches[index].packets, with: UniqueArray()), to: destination)
		}
		return result
	}

	/// As ``route(_:)``, also mirroring retried hybrid initiations
	/// (`HandshakeRetry`) to each peer's ``mirrorRoutes`` entry.
	/// Only timer dispatch retries handshakes, so only that path calls this.
	package func routeMirroringRetries(
		_ input: consuming UniqueArray<PacketBatch<Transport::PeerID>>
	) -> PacketBatches<UnderlayDestination<Endpoint>> {
		var batches = consume input
		var result = PacketBatches<UnderlayDestination<Endpoint>>()
		for index in batches.indices {
			let peer = batches[index].destination
			guard let destination = routes[peer] else { continue }
			if let mirror = mirrorRoutes[peer], mirror != destination {
				let mirrorsAll = untrusted.contains(peer)
				for position in batches[index].packets.indices
				where mirrorsAll || batches[index].packets[position].isMarkedHybridRetry {
					result.append(batches[index].packets[position].copy(), to: mirror)
				}
			}
			result.append(exchange(&batches[index].packets, with: UniqueArray()), to: destination)
		}
		return result
	}
}

extension OutboundUnderlayRouter: Sendable where Endpoint: Sendable {}
