// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import TunnelIO

@testable import Control
@testable import Tailscale

// Go v1.106 control/controlknobs UpdateFromNodeAttributes for the three
// magicsock UDP offload knobs (capability versions 140 and 141; U6).
@Suite("Control UDP offload switches")
struct UDPOffloadSwitchesTests {
	private static func node(_ json: String) throws -> Control::Node {
		try ControlJSON.decode(Control::Node.self, from: Array(json.utf8).span)
	}

	@Test("Each switch is on exactly when the self node's capability map has its key")
	func presence() throws {
		#expect(try UDPOffloadSwitches(node: Self.node(#"{"CapMap":{}}"#)) == UDPOffloadSwitches())
		let all = try Self.node(
			#"{"CapMap":{"disable-udp-gro":null,"disable-udp-gso":[],"never-gso-equal-tail":[true]}}"#
		)
		#expect(
			UDPOffloadSwitches(node: all)
				== UDPOffloadSwitches(
					disablesReceiveAggregation: true,
					disablesSegmentation: true,
					appendsSentinelTail: true
				)
		)
		// The TUN offload knobs have no userspace counterpart, and the legacy
		// Capabilities list is not a node attribute map.
		let other = try Self.node(
			#"{"Capabilities":["disable-udp-gso"],"CapMap":{"disable-tun-udp-gro":null,"disable-tun-tcp-gro":null}}"#
		)
		#expect(UDPOffloadSwitches(node: other) == UDPOffloadSwitches())
	}
}
