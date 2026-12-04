// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Control
@testable import Tailscale

@Suite("ts_control::NodeStatus::new public projection")
struct NodeInfoTests {
	@Test(
		"All online/last-seen combinations retain reference semantics",
		arguments: [nil, false, true] as [Bool?],
		[false, true]
	)
	func status(
		online: Bool?,
		hasLastSeen: Bool
	) throws {
		var node = Node()
		node.online = online
		node.lastSeen = hasLastSeen ? try ControlTimestamp("2026-10-21T01:02:03.123456789Z") : nil
		let expected: NodeStatus
		switch (online, hasLastSeen) {
		case (true, false): expected = .online
		case (false, _), (nil, true): expected = .offline(lastSeen: node.lastSeen?.text, observedAt: .seconds(100))
		default: expected = .unknown
		}
		let info = NodeInfo(node, observedAt: .seconds(100))
		#expect(info.status == expected)
		#expect(info.machineKey == nil)
		#expect(info.discoKey == nil)
		#expect(info.nodeKeyExpiry == nil)
	}

	@Test("A changed offline timestamp advances its local observation time")
	func newerOfflineReport() throws {
		var node = Node()
		node.online = false
		node.lastSeen = try ControlTimestamp("2026-10-21T02:00:00Z")
		let second = NodeInfo(node, observedAt: .seconds(200))
		#expect(second.status == .offline(lastSeen: "2026-10-21T02:00:00Z", observedAt: .seconds(200)))
	}
}
