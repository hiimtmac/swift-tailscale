// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import DataplaneNative
import DNS

extension TailscaleNode {
	/// The exit-node candidates and what the current selection achieved, at
	/// once and without waiting for a network map. Select an exit node with
	/// ``updatePreferences(_:)`` and ``NodePreferences/exitNodeID``.
	public var exitNodeStatus: ExitNodeStatus { publishedExitNodeStatus }

	/// Follows ``exitNodeStatus``: the current value first, then each change
	/// after a network map, a presence or path change, a preference update or
	/// a restart. A slow reader may skip intermediate values. Ends when the
	/// node stops.
	public func exitNodeStatusUpdates() -> NodeUpdates<ExitNodeStatus> {
		NodeUpdates { revision throws(NodeError) in try await self.nextExitNodeStatus(after: revision) }
	}

	/// Recomputes the status and wakes observers when it changed.
	func exitNodeChanged() {
		let status = computeExitNodeStatus()
		guard status != publishedExitNodeStatus else { return }
		publishedExitNodeStatus = status
		exitNodeRevision += 1
		for continuation in exitNodeWaiters.values { continuation.finish() }
	}

	/// The current runtime's installed exit routes; a replaced runtime's late
	/// report is ignored.
	func exitRouteChanged(_ route: ExitRouteState, from services: any NodeServices) {
		guard self.services === services else { return }
		exitRoute = route
		exitNodeChanged()
	}

	var pendingExitNodeUpdateCount: Int { exitNodeWaiters.count }

	private func computeExitNodeStatus() -> ExitNodeStatus {
		let candidates = (snapshot?.peers.values.filter(\.offersExitNode) ?? []).compactMap { peerInfos[$0.id] }
			.sorted { $0.id < $1.id }
		return ExitNodeStatus(candidates: candidates, selection: computeSelection())
	}

	/// Off, pending, unavailable or active, from the requested ID, the network
	/// map and this runtime's installed routes. Presence, an installed route and
	/// working egress are separate facts; only the first two are known here.
	private func computeSelection() -> ExitNodeSelection {
		guard let id = configuration.preferences.selectedExitNodeID else { return .off }
		guard let snapshot, let local = selfInfo else { return .pending(stableID: id) }
		guard let node = snapshot.peers.values.first(where: { $0.stableId == id }), let info = peerInfos[node.id]
		else {
			return .unavailable(stableID: id, reason: .notInNetworkMap)
		}
		let offered = node.exitRouteFamilies
		let ipv4 = offered.ipv4 && local.ipv4Address != nil
		let ipv6 = offered.ipv6 && local.ipv6Address != nil
		guard ipv4 || ipv6 else { return .unavailable(stableID: id, reason: .notOffered) }
		if node.expired { return .unavailable(stableID: id, reason: .expired) }
		if node.online == false { return .unavailable(stableID: id, reason: .offline) }
		// The routes must belong to this selection: an earlier selection's
		// installed routes never count as success.
		guard let exitRoute, exitRoute.stableID == id, exitRoute.ipv4 && ipv4 || exitRoute.ipv6 && ipv6 else {
			return .pending(stableID: id)
		}
		return .active(
			ExitNodeRoute(
				peer: info,
				ipv4: ipv4 && exitRoute.ipv4,
				ipv6: ipv6 && exitRoute.ipv6,
				nameResolution: ExitNodeNameResolution(DNSPlan(snapshot: snapshot, exitNodeID: id).mode)
			)
		)
	}

	func nextExitNodeStatus(after revision: UInt64?) async throws(NodeError) -> (UInt64, ExitNodeStatus)? {
		while true {
			guard !Task.isCancelled else { throw .cancelled }
			if revision != exitNodeRevision { return (exitNodeRevision, publishedExitNodeStatus) }
			if phase == .stopped { return nil }
			let id = allocateID()
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			exitNodeWaiters[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			exitNodeWaiters.removeValue(forKey: id)
		}
	}
}

extension ExitNodeNameResolution {
	init(_ source: ResolverSource) {
		switch source {
		case .exitNode, .wireGuardExitNode: self = .exitNode
		case .controlResolvers: self = .controlResolvers
		case .fallbackResolvers: self = .fallbackResolvers
		case .none: self = .unavailable
		}
	}
}
