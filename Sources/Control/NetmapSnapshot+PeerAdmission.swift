// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PacketFilter

extension NetmapSnapshot {
	/// Removes peers that Tailnet Lock rejects.
	package mutating func removePeers(_ ids: some Sequence<Int64>) {
		for id in ids { peers.removeValue(forKey: id) }
	}

	/// Go's `packetFilterPermitsUnlockedNodes`: peers that control marks as unsigned
	/// may not reach this node, so a packet filter that admits one is not valid and
	/// none of it is used. This applies whether or not the tailnet is locked.
	package mutating func dropFilterAdmittingUnsignedPeers() {
		let unsigned = peers.values.filter(\.unsignedPeerApiOnly).flatMap { $0.addresses.map(\.prefix) }
		guard !unsigned.isEmpty, packetFilter.admits(anyOf: unsigned) else { return }
		packetFilter = MapFilter()
	}
}
