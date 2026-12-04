// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_packetfilter.

import PacketFilter
import Testing

@Suite("ts_packetfilter::filter::map_impl::test")
struct MapFilterTests {
	@Test("empty")
	func empty() {
		replay(MapFilterCases.empty)
	}

	@Test("match_one_ip")
	func matchOneIP() {
		replay(MapFilterCases.matchOneIP)
	}

	@Test("match_one_cap")
	func matchOneCap() {
		replay(MapFilterCases.matchOneCap)
	}

	@Test("match_ip_or_cap")
	func matchIPOrCap() {
		replay(MapFilterCases.matchIPOrCap)
	}

	private func replay(_ operations: [MapFilterCases.Operation]) {
		var filter = MapFilter()
		for operation in operations {
			switch operation {
			case .insert(let name, let rules): filter.insert(name, rules: rules)
			case .check(let packet, let caps, let expected):
				#expect(filter.matchFor(packet, caps: caps.span) == expected)
				#expect(filter.matches(packet, caps: caps.span) == (expected != nil))
			}
		}
	}
}
