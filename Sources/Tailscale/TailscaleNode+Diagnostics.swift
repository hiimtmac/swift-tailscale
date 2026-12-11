// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import DataplaneNative
import Disco
import NIOCore
import TransportNative

extension TailscaleNode {
	/// Pings the peer that owns `address` with a Disco ping, as `tailscale ping`
	/// does by default: through its DERP relay and over UDP, to its current
	/// direct path or else every endpoint it advertises. Returns the first reply;
	/// a later call may find a direct path after the first went through DERP.
	/// Throws `nameNotFound` when no peer owns the address, and `timedOut` when
	/// nothing answers within `timeout`, or at once when the peer has no Disco
	/// key, relay region or endpoint to ping.
	public func ping(_ address: IPAddress, timeout: Duration = .seconds(5)) async throws(NodeError) -> PingResult {
		try await waitForMap()
		let address = address.unmapped
		guard let match = database.get(.address(address.raw)), let peer = peerInfos[match.node.id] else {
			throw .nameNotFound
		}
		guard let services else { throw .stopped }
		guard let reply = try await services.ping(controlID: peer.id, timeout: timeout) else {
			throw .timedOut
		}
		let path: PingResult.Path =
			switch reply.path {
			case .direct(let endpoint):
				.direct(SocketEndpoint(address: IPAddress(endpoint.address), port: endpoint.port))
			case .relay(let region): .relay(region: Int(region))
			}
		return PingResult(peer: peer, path: path, latency: reply.latency)
	}

	/// The path this node sends `peer`'s packets on now, like the `CurAddr` and
	/// `Relay` of `tailscale status`: the direct UDP endpoint that path discovery
	/// selected and still trusts, or else the peer's home DERP region. This
	/// reads the current choice and sends nothing; ``ping(_:timeout:)`` probes
	/// instead. Returns nil while there is neither a direct path nor a
	/// connection to the peer's relay region, for example before its first
	/// packet. Throws `nameNotFound` when `peer` is not a current peer,
	/// including this node itself.
	public func currentPath(to peer: NodeInfo) async throws(NodeError) -> PeerPath? {
		try await waitForMap()
		guard peerInfos[peer.id] != nil else { throw .nameNotFound }
		guard let services else { throw .stopped }
		switch try await services.currentPath(controlID: peer.id) {
		case .direct(let endpoint):
			return .direct(SocketEndpoint(address: IPAddress(endpoint.address), port: endpoint.port))
		case .relay(let region): return .relay(region: Int(region))
		case nil: return nil
		}
	}

	/// The node's latest network measurement, like `tailscale netcheck`: DERP
	/// region latencies, its home region and public UDP address. Waits for the
	/// first measurement after the network map arrives. The node measures again
	/// when the relay map or host network changes.
	public func networkReport() async throws(NodeError) -> NetworkReport {
		try await waitForMap()
		guard let services else { throw .stopped }
		let measurement = try await services.networkMeasurement()
		let regions = snapshot?.derpMap?.regions ?? [:]
		let latencies = measurement.regions.map { region in
			NetworkReport.RegionLatency(
				id: region.id,
				code: regions[region.id]?.code ?? "",
				name: regions[region.id]?.name ?? "",
				latency: region.latency
			)
		}
		let endpoint = measurement.publicAddress.flatMap { address -> SocketEndpoint? in
			guard let text = address.ipAddress, let port = address.port, let ip = try? IPAddress(text),
				let port = UInt16(exactly: port)
			else { return nil }
			return SocketEndpoint(address: ip, port: port)
		}
		return NetworkReport(
			regions: latencies,
			homeRegion: measurement.homeRegion,
			publicEndpoint: endpoint,
			ipv6: measurement.ipv6
		)
	}

	/// Counters of traffic this node discarded, totalled over its lifetime,
	/// including runtimes replaced after a logout or key regeneration. Zero
	/// before `run()`, and final after the node stops.
	public func statistics() async -> NodeStatistics {
		var statistics = retiredStatistics
		if let services { statistics.droppedInboundPackets &+= await services.droppedInboundPackets() }
		return statistics
	}

	/// Adds the installed runtime's final counts and detaches it in one actor
	/// step, so a concurrent `statistics()` counts them exactly once.
	func retire(_ ended: any NodeServices) async {
		let dropped = await ended.droppedInboundPackets()
		guard services === ended else { return }
		retiredStatistics.droppedInboundPackets &+= dropped
		services = nil
		exitRoute = nil
		exitNodeChanged()
	}
}
