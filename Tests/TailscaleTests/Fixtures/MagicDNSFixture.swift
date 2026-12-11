// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys

@testable import Control

extension NetmapSnapshot {
	/// Node cases from ipn/ipnlocal/resolve_test.go::TestResolveMagicDNS,
	/// tailscale.com v1.104.1 (7f4efe814ff14b064eb080344389ceb9ea2d37ac).
	static func magicDNSFixture() throws -> Self {
		var snapshot = Self()
		for (id, name) in [(1, "self"), (2, "peer1"), (3, "v6only")] {
			var node = Node()
			node.id = Int64(id)
			node.name = name + ".tail-scale.ts.net."
			node.key = NodePublicKey(bytes: .init(repeating: UInt8(id)))
			node.addresses = try [IPPrefixText("fd7a:115c:a1e0::\(id)/128")]
			if id != 3 { try node.addresses.insert(IPPrefixText("100.64.0.\(id)/32"), at: 0) }
			if id == 1 { snapshot.node = node } else { snapshot.peers[node.id] = node }
		}
		return snapshot
	}
}
