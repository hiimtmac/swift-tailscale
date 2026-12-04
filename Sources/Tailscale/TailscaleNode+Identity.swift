// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import DataplaneNative

extension TailscaleNode {
	/// Identifies the tailnet device at `address`, as Go's `WhoIs` does: the node
	/// that owns this tailnet address (a peer, or this node), its owner, and the
	/// capabilities the tailnet policy grants it toward this node. Pass the remote
	/// address of an accepted connection to learn who connected; IPv4-mapped IPv6
	/// addresses are matched as IPv4. Returns nil when no node owns the address, or
	/// control has not sent its owner's profile. Addresses reached only through a
	/// subnet route belong to no node.
	public func whoIs(_ address: IPAddress) async throws(NodeError) -> PeerIdentity? {
		try await waitForMap()
		guard let snapshot else { return nil }
		let address = address.unmapped
		let owner: Control::Node
		let info: NodeInfo
		if let match = database.get(.address(address.raw)), match.node.owns(address),
			let peer = peerInfos[match.node.id]
		{
			(owner, info) = (match.node, peer)
		} else if let local = snapshot.node, local.owns(address), let selfInfo {
			(owner, info) = (local, selfInfo)
		} else {
			return nil
		}
		guard let user = info.user else { return nil }
		return PeerIdentity(node: info, user: user, capabilities: capabilities(of: owner, from: address))
	}

	/// Accepts a connection's `remoteEndpoint`; the port is not needed.
	public func whoIs(_ endpoint: SocketEndpoint) async throws(NodeError) -> PeerIdentity? {
		try await whoIs(endpoint.address)
	}

	/// Go's `peerCapsLocked`: grants toward this node's first single address of
	/// the source's family. A peer outside tailnet lock's coverage may hold only
	/// the Funnel ingress capability, so a compromised control server cannot
	/// grant it more.
	private func capabilities(
		of owner: Control::Node,
		from source: IPAddress
	) -> [String: [String]] {
		guard let snapshot, let local = snapshot.node,
			let destination = local.addresses.first(where: {
				$0.length == $0.ip.bitCount && $0.ip.isIPv4 == source.isIPv4
			})
		else { return [:] }
		let granted = snapshot.capabilityGrants.capabilities(from: source.raw, to: destination.ip.address)
		guard owner.unsignedPeerApiOnly else { return granted }
		let ingress = "tailscale.com/cap/ingress"
		return granted[ingress].map { [ingress: $0] } ?? [:]
	}
}

extension Control::Node {
	/// Whether `address` is one of this node's single tailnet addresses.
	fileprivate func owns(_ address: IPAddress) -> Bool {
		addresses.contains { $0.length == $0.ip.bitCount && $0.ip.address == address.raw }
	}
}
