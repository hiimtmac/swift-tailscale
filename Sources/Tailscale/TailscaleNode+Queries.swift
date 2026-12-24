// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Dataplane
import DataplaneNative

extension TailscaleNode {
	public func selfNode() async throws(NodeError) -> NodeInfo {
		try await waitForMap()
		guard let selfInfo else { throw .invalidControlResponse }
		return selfInfo
	}

	/// The tailnet this node is signed in to: control's name for it and the
	/// MagicDNS suffix. Waits for the first network map. `peerUpdates()`
	/// yields after every network map, including one that changes only this
	/// node or the tailnet, so read this again on each value to follow renames.
	public func currentTailnet() async throws(NodeError) -> TailnetInfo {
		let local = try await selfNode()
		return TailnetInfo(
			name: snapshot?.domain,
			magicDNSSuffix: local.tailnet,
			magicDNSEnabled: snapshot?.dnsConfig?.magicDNS ?? false
		)
	}

	/// This node's tailnet IPv4 address. Throws ``NodeError/unaddressable`` when
	/// the tailnet assigned none, as on an IPv6-only tailnet.
	public func ipv4Address() async throws(NodeError) -> IPAddress {
		guard let address = try await selfNode().ipv4Address else { throw .unaddressable }
		return address
	}

	/// This node's tailnet IPv6 address. Throws ``NodeError/unaddressable`` when
	/// the tailnet assigned none, as some self-hosted control servers do.
	public func ipv6Address() async throws(NodeError) -> IPAddress {
		guard let address = try await selfNode().ipv6Address else { throw .unaddressable }
		return address
	}

	/// Exact case-sensitive metadata lookup, accepting trailing dots. This does
	/// not perform DNS resolution or search-name expansion.
	public func peer(named name: String) async throws(NodeError) -> NodeInfo? {
		try await waitForMap()
		var name = name[...]
		while name.last == "." { name.removeLast() }
		guard let match = database.get(.name(String(name))) else { return nil }
		return peerInfos[match.node.id]
	}

	public func peer(tailnetIP address: IPAddress) async throws(NodeError) -> NodeInfo? {
		try await waitForMap()
		guard let match = database.get(.address(address.raw)),
			let info = peerInfos[match.node.id],
			info.ipv4Address == address || info.ipv6Address == address
		else { return nil }
		return info
	}

	/// All peers accepting the most-specific matching advertised route. This
	/// metadata query ignores ``NodeConfiguration/acceptsSubnetRoutes``; it does
	/// not enable subnet routing or install routes on the host.
	public func peers(routingTo address: IPAddress) async throws(NodeError) -> [NodeInfo] {
		try await waitForMap()
		return database.peers(routingTo: address.raw).compactMap { peerInfos[$0.node.id] }.sorted { $0.id < $1.id }
	}

	public func peerUpdates() -> NodeUpdates<[NodeInfo]> {
		NodeUpdates { revision throws(NodeError) in try await self.nextPeers(after: revision) }
	}

	public func stateUpdates() -> NodeUpdates<NodeState> {
		NodeUpdates { revision throws(NodeError) in try await self.nextState(after: revision) }
	}

	var pendingMapCount: Int { mapWaiters.count }
	var pendingPeerUpdateCount: Int { peerWaiters.count }

	func waitForMap() async throws(NodeError) {
		while true {
			try checkQuery()
			if selfInfo != nil { return }
			let id = allocateID()
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			mapWaiters[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			mapWaiters.removeValue(forKey: id)
		}
	}

	private func checkQuery() throws(NodeError) {
		guard !Task.isCancelled else { throw .cancelled }
		if let terminalError { throw terminalError }
		guard phase != .stopping, phase != .stopped else { throw .stopped }
	}

	private func nextPeers(after revision: UInt64?) async throws(NodeError) -> (UInt64, [NodeInfo])? {
		while true {
			guard !Task.isCancelled else { throw .cancelled }
			if let terminalError { throw terminalError }
			if phase == .stopped { return nil }
			if revision != peerRevision {
				let peers = orderedPeerInfos ?? peerInfos.values.sorted { $0.id < $1.id }
				orderedPeerInfos = peers
				return (peerRevision, peers)
			}
			let id = allocateID()
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			peerWaiters[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			peerWaiters.removeValue(forKey: id)
		}
	}

	private func nextState(after revision: UInt64?) async throws(NodeError) -> (UInt64, NodeState)? {
		while true {
			guard !Task.isCancelled else { throw .cancelled }
			// Deliver the final state (including its failure) before termination.
			if revision != stateRevision { return (stateRevision, state) }
			if phase == .stopped { return nil }
			let id = allocateID()
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			stateWaiters[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			stateWaiters.removeValue(forKey: id)
		}
	}
}
