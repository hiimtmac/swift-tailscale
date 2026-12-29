// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.90.0 control/controlclient/map.go supplies authoritative wire merge rules.
import PacketFilter

/// Mutated synchronously by the one stream reader. Runtime peer indexes, routes
/// and relay connections remain consumer responsibilities.
/// Merge rules: <doc:NetmapUpdates#Merge-rules>.
package struct NetmapState {
	package private(set) var snapshot = NetmapSnapshot()

	package init() {}

	package mutating func apply(
		_ response: MapResponse,
		now: ControlTimestamp
	) throws(MapPollingError) {
		guard response.keepAlive || snapshot.node != nil || response.node != nil else {
			throw .missingInitialNode
		}
		if let plan = response.controlDialPlan { snapshot.dialPlan = plan }
		guard !response.keepAlive else { return }
		if let node = response.node { snapshot.node = node }
		if let derp = response.derpMap { merge(derp) }
		if let dns = response.dnsConfig { snapshot.dnsConfig = dns }
		if let lock = response.tkaInfo { snapshot.tailnetLock = lock }
		// Go v1.104.7 control/controlclient/map.go keeps the last nonempty domain.
		if !response.domain.isEmpty { snapshot.domain = response.domain }
		if let peers = response.peers, !peers.isEmpty {
			snapshot.peers.removeAll(keepingCapacity: true)
			for peer in peers { snapshot.peers[peer.id] = peer }
		} else {
			for id in response.peersRemoved ?? [] { snapshot.peers.removeValue(forKey: id) }
			for peer in response.peersChanged ?? [] { snapshot.peers[peer.id] = peer }
			for (id, seen) in response.peerSeenChange.values {
				snapshot.peers[id]?.lastSeen = seen ? now : nil
			}
			for (id, online) in response.onlineChange.values {
				snapshot.peers[id]?.online = online
			}
			for patch in response.peersChangedPatch ?? [] {
				snapshot.peers[patch.nodeId]?.apply(patch)
			}
		}
		for profile in response.userProfiles { snapshot.userProfiles[profile.id] = profile }
		let filterUpdates = response.packetFilters.filter { $0.key != "*" || $0.value == nil }
		snapshot.packetFilter.applyUpdate(
			packetFilter: response.packetFilter.map { $0.compactMap(\.networkRule) },
			updates: filterUpdates.mapValues { $0.map { $0.compactMap(\.networkRule) } }
		)
		snapshot.capabilityGrants.apply(packetFilter: response.packetFilter, updates: filterUpdates)
	}

	private mutating func merge(_ update: DerpMap) {
		var result = update
		if let old = snapshot.derpMap {
			if !update.hasRegions {
				result.regions = old.regions
				result.omitDefaultRegions = old.omitDefaultRegions
			}
			if result.homeParams == nil {
				result.homeParams = old.homeParams
			} else if !result.homeParams!.hasRegionScore, let oldParams = old.homeParams {
				result.homeParams!.regionScore = oldParams.regionScore
			}
		}
		snapshot.derpMap = result
	}
}

extension Node {
	fileprivate mutating func apply(_ patch: PeerChange) {
		if patch.derpRegion != 0 { homeDerp = patch.derpRegion }
		if patch.cap.rawValue != 0 { cap = patch.cap }
		if let value = patch.capMap { capMap = value }
		if let value = patch.endpoints { endpoints = value }
		if let value = patch.key { key = value }
		if let value = patch.keySignature { keySignature = value }
		if let value = patch.discoKey { discoKey = value }
		if let value = patch.online { online = value }
		if let value = patch.lastSeen { lastSeen = value }
		if let value = patch.keyExpiry { keyExpiry = value }
	}
}
