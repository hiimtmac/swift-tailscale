// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Dataplane
package import Disco
package import Keys
package import Transport
package import Tunnel

package import struct Disco.Endpoint

extension PeerRuntime {
	/// Transfers the only private-key owner into the same isolation domain as the
	/// peer database. Reconfiguration drops pending transactions from the old key.
	package func configureDisco(key: consuming DiscoKeyPair) throws(DiscoExchangeError) {
		guard !stopped else { throw .unavailable }
		clearPathDiscovery()
		disco = DiscoExchange(key: key, nodeKey: nodeKey, clock: clock)
		// DX6: the next established sessions advertise the new key.
		if advertisesDiscoKeys { reconfigureTunnelPeers() }
		discoveryWake?.finish()
	}

	package var pendingDiscoProbeCount: Int { disco?.pendingCount ?? 0 }
	package var pendingPingCount: Int { disco?.pendingPingCount ?? 0 }
	/// Cached per-peer agreements (DX3) and remembered UDP Ping sources (DX5).
	package var discoSharedKeyCount: Int { disco?.sharedKeyCount ?? 0 }
	package var discoPingSourceCount: Int { disco?.pingSourceCount ?? 0 }

	package func clearDiscoProbes(for peer: Transport::PeerID) {
		disco?.clear(peer)
	}

	package func makeDiscoPing(
		to peer: Transport::PeerID,
		endpoint: Endpoint
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		guard !stopped, let packet = try disco?.ping(to: peer, endpoint: endpoint, database: database)
		else { throw .unavailable }
		return packet
	}

	/// The caller sends this on the peer's DERP route, never on a direct UDP path.
	package func makeCallMeMaybe(
		to peer: Transport::PeerID,
		endpoints: [Endpoint]
	) throws(DiscoExchangeError) -> Tunnel::Packet {
		guard !stopped,
			let packet = try disco?.callMeMaybe(to: peer, endpoints: endpoints.span, database: database)
		else { throw .unavailable }
		return packet
	}

	package func receiveDisco(
		_ packet: consuming Tunnel::Packet,
		from source: UnderlayDestination<DiscoAddress>,
		udpTransport: UnderlayTransportID
	) throws(DiscoExchangeError) -> DiscoExchangeResult {
		guard !stopped, disco != nil else { throw .unavailable }
		var output = DiscoExchangeResult()
		let region = discoRelayRegion(source)
		try disco?.receive(
			packet,
			from: source,
			udpTransport: udpTransport,
			relayRegion: region,
			database: database,
			into: &output
		)
		recordDiscovery(output)
		return output
	}

	/// Consumes the ordinary dataplane's classified Disco batch. Every packet is
	/// independently authenticated; Geneve metadata never supplies peer identity.
	package func receiveDisco(
		_ batch: consuming ProtocolBatch<DiscoAddress>,
		udpTransport: UnderlayTransportID
	) throws(DiscoExchangeError) -> DiscoExchangeResult {
		guard !stopped, disco != nil else { throw .unavailable }
		var output = DiscoExchangeResult()
		let region = discoRelayRegion(batch.source)
		for i in batch.packets.indices {
			do {
				try disco?.receive(
					batch.packets[i].packet,
					from: batch.source,
					udpTransport: udpTransport,
					relayRegion: region,
					database: database,
					into: &output
				)
			} catch {
				output.rejected.append(error)
			}
		}
		recordDiscovery(output)
		return output
	}

	/// Region identity comes from the receiving transport's current control map,
	/// never from the peer's home region or a claimed field in the Ping.
	private func discoRelayRegion(_ source: UnderlayDestination<DiscoAddress>) -> UInt16? {
		guard source.endpoint.isRelay,
			let region = derpTransports.first(where: { $0.value == source.transport })?.key,
			region > 0
		else { return nil }
		return UInt16(exactly: region)
	}
}
