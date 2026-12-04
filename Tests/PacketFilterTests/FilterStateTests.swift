// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1.

import PacketFilter
import Testing

@Suite("ts_packetfilter_state::test")
struct FilterStateTests {
	// Same state operations and converted values as upstream basic; JSON conversion
	// itself is tested in ControlTests, including the four serde default protocols.
	@Test("basic")
	func basic() {
		var filter = MapFilter()
		filter.applyUpdate(updates: ["*": nil])
		#expect(filter.count == 0)
		filter.applyUpdate(updates: ["base": []])
		#expect(filter.count == 0)
		var rule = MapFilterCases.defaultRule
		rule.protos = [.icmp, .icmpv6, .tcp, .udp]
		filter.applyUpdate(updates: ["base": [rule]])
		#expect(filter.count == 1)
		#expect((filter.matches(MapFilterCases.packet)) == true)
		filter.applyUpdate(updates: ["*": nil])
		#expect(filter.count == 0)
	}

	@Test("legacy, clear, replacement, deletion and literal star precedence")
	func updatePrecedence() {
		var filter = MapFilter()
		let rules = [MapFilterCases.defaultRule]
		filter.applyUpdate(packetFilter: rules)
		#expect(filter.matchFor(MapFilterCases.packet) == "base")
		filter.applyUpdate(updates: [:])
		#expect(filter.count == 1)
		filter.applyUpdate(packetFilter: rules, updates: ["*": nil, "new": rules])
		#expect(filter.count == 1)
		#expect(filter.matchFor(MapFilterCases.packet) == "new")
		filter.applyUpdate(updates: ["new": nil, "*": rules])
		#expect(filter.matchFor(MapFilterCases.packet) == "*")
		filter.applyUpdate(updates: ["*": []])
		#expect(filter.count == 0)
		filter.applyUpdate(packetFilter: [])
		#expect(filter.count == 1)  // Empty legacy base is retained, unlike named empty updates.
		#expect((!filter.matches(MapFilterCases.packet)) == true)
		filter.applyUpdate(packetFilter: rules, updates: ["base": []])
		#expect(filter.count == 0)
	}

	@Test("deny defaults, conjunction, capability bytes, and ordered names")
	func matchingEdges() {
		var filter = MapFilter()
		#expect((!DropAllFilter().matches(MapFilterCases.packet)) == true)
		filter.insert("z", rules: [MapFilterCases.defaultRule])
		filter.insert("a", rules: [MapFilterCases.defaultRule])
		#expect(filter.matchFor(MapFilterCases.packet) == "a")
		var packet = MapFilterCases.packet
		packet.port = 79
		#expect((!filter.matches(packet)) == true)
		packet = MapFilterCases.packet
		packet.ipProto = .udp
		#expect((!filter.matches(packet)) == true)
		var rule = MapFilterCases.defaultRule
		rule.src = SrcMatch(caps: ["é"])
		filter.clear()
		filter.insert("é", rules: [rule])
		#expect((filter.matches(MapFilterCases.packet, caps: ["é"].span)) == true)
		#expect((!filter.matches(MapFilterCases.packet, caps: ["e\u{301}"].span)) == true)
		filter.insert("e\u{301}", rules: [MapFilterCases.defaultRule])
		#expect(filter.count == 2)  // Rust strings compare UTF-8 bytes, not normalization.
	}
}
