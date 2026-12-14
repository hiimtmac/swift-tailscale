// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import NIOSSL
import TransportNative

/// How a ``Server`` chooses the DERP region its address embeds.
public enum RelaySelection: Sendable, Equatable {
	/// Fetch the DERP map and use the region with the lowest measured latency,
	/// or a random region if none answers: Go's default (`RegionID` -1).
	case automatic
	/// A region of the DERP map, by ID.
	case region(id: Int64)
	/// This region, without fetching a DERP map: Go's `Server.Region`, for
	/// your own relays.
	case custom(RelayRegion)
}

/// The default DERP map of Go Tailcat's public relays.
public let defaultDERPMapURL = "https://tailcat.dev/derpmap.json"

extension RelayRegion {
	/// Go's Expand defaults: a region without an ID is region 1 and nodes
	/// without one take the region's.
	func normalized() -> RelayRegion {
		var region = self
		if region.regionID == 0 { region.regionID = 1 }
		for node in region.nodes.indices where region.nodes[node].regionID == 0 {
			region.nodes[node].regionID = region.regionID
		}
		return region
	}

	/// Go's ConnInfo.Expand: embedded regions win; otherwise fetch the map and
	/// look the ID up, or for -1 pick the lowest-latency region. Go shuffles
	/// each region's nodes before picking, so servers spread across them.
	static func resolve(
		embedded: [RelayRegion],
		regionID: Int64,
		derpMapURL: String,
		mode: DERPMapFetcher.Mode,
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration? = nil,
		fetcher: DERPMapFetcher = .shared
	) async throws(TailcatError) -> RelayRegion {
		if let first = embedded.first {
			return first.normalized()
		}
		guard regionID != 0 else { throw .unknownRegion(0) }
		let regions = try await fetcher.regions(
			at: derpMapURL,
			mode: mode,
			trustRoots: trustRoots,
			proxies: proxies
		)
		guard regionID == -1 else {
			guard let region = regions[regionID] else { throw .unknownRegion(regionID) }
			return region.normalized()
		}
		if let best = await lowestLatency(regions, trustRoots: trustRoots, proxies: proxies) {
			return best
		}
		// Nothing answered: Go picks a random region rather than failing.
		guard let id = regions.keys.sorted().randomElement(), let region = regions[id] else {
			throw .unknownRegion(-1)
		}
		return region.normalized()
	}

	/// The normalized region with the lowest measured latency, or nil when none
	/// answers. Go shuffles each region's nodes before measuring, so servers
	/// spread across them.
	static func lowestLatency(
		_ regions: [Int64: RelayRegion],
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration?
	) async -> RelayRegion? {
		var regions = regions
		for id in regions.keys {
			regions[id]?.nodes.shuffle()
		}
		var derpMap = DerpMap()
		derpMap.regions = Dictionary(uniqueKeysWithValues: regions.map { (Int($0.key), $0.value.derpRegion) })
		let map = derpMap
		let clock = ContinuousClock()
		// Go's Expand bounds the map fetch and netcheck together by ten seconds,
		// and netcheck's GetReport stops itself after ReportTimeout (5 s). The
		// measurement's own deadlines (NC2) apply that bound; a region that has not
		// answered by then counts as no answer, and regions that did answer are kept.
		let contexts = HTTPSProbeContexts(trustRoots: trustRoots)
		let measured = await DERPLatency.measure(map: map, clock: clock) { server, configuration in
			await HTTPSProbe.measure(
				server: server,
				configuration: configuration,
				clock: clock,
				contexts: contexts,
				proxies: proxies
			)
		}
		guard let best = measured.first, let region = regions[Int64(best.id)] else { return nil }
		return region.normalized()
	}

	/// The regions of the DERP map at `derpMapURL`, sorted by region ID, as Go's
	/// `FetchDERPMap` returns them for a server (`ExpandForServer`): what
	/// `tailcat genkey --region` matches against and lists.
	public static func regions(
		derpMapURL: String = defaultDERPMapURL
	) async throws(TailcatError) -> [RelayRegion] {
		let regions = try await DERPMapFetcher.shared.regions(
			at: derpMapURL,
			mode: .server,
			trustRoots: .default,
			proxies: ProxyConfiguration.processEnvironment
		)
		return regions.keys.sorted().compactMap { regions[$0] }
	}

	/// Go's `PickBestRegion`: the region among `regions` with the lowest
	/// measured latency, or nil when none answers within the measurement's
	/// deadlines. Unlike a server starting with ``RelaySelection/automatic``,
	/// no random region is chosen, so `genkey --fixed-region` never records a
	/// region nobody measured.
	public static func nearest(among regions: [RelayRegion]) async -> RelayRegion? {
		let keyed = Dictionary(regions.map { ($0.regionID, $0) }, uniquingKeysWith: { first, _ in first })
		return await lowestLatency(keyed, trustRoots: .default, proxies: ProxyConfiguration.processEnvironment)
	}
}
