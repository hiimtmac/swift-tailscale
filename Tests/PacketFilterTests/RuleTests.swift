// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior checks for tailscale-rs v0.6.1 ts_packetfilter rule values.

import BART
import PacketFilter
import Testing

@Suite("PacketFilter rule values")
struct RuleTests {
	@Test("Core rules default to empty collections, not JSON protocol defaults")
	func defaults() {
		let rule = Rule()
		#expect(rule.src == SrcMatch())
		#expect(rule.src.pfxs.isEmpty)
		#expect(rule.src.caps.isEmpty)
		#expect(rule.protos.isEmpty)
		#expect(rule.dst.isEmpty)
		let rules: Ruleset = []
		#expect(rules.isEmpty)
	}

	@Test("Protocol numbers retain the complete signed 64-bit Rust domain")
	func protocols() {
		let values: [Int64] = [.min, -41239, -1, 0, 1, 6, 17, 58, 255, 256, 103_845_812, .max]
		let protocols = values.map(IpProto.init)
		#expect(protocols.map(\.rawValue) == values)
		#expect(protocols.reversed().sorted() == protocols)
		#expect(Set(protocols).count == values.count)
		#expect(IpProto.icmp == IpProto(1))
		#expect(IpProto.icmpv6 == IpProto(58))
		#expect(IpProto.tcp == IpProto(6))
		#expect(IpProto.udp == IpProto(17))
	}

	@Test("Port ranges preserve inclusive and reversed endpoints")
	func portRanges() {
		let full = PortRange(first: 0, last: .max)
		#expect(full.first == 0)
		#expect(full.last == .max)
		let single = PortRange(first: 80, last: 80)
		#expect(single.first == single.last)
		let reversed = PortRange(first: .max, last: 0)
		#expect(reversed.first == .max)
		#expect(reversed.last == 0)
		#expect(reversed != full)
	}

	@Test("A copied rule is an independent configuration snapshot")
	func snapshot() {
		let v4 = IPAddress.v4([1, 2, 3, 4])
		let v6 = IPAddress.v6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		let original = Rule(
			src: SrcMatch(pfxs: [IPPrefix(v4, length: 24)], caps: ["testcap"]),
			protos: [.tcp],
			dst: [DstMatch(ports: PortRange(first: 80, last: 80), ips: [IPPrefix(v6, length: 128)])]
		)
		var copy = original
		copy.src.pfxs.append(IPPrefix(v6, length: 64))
		copy.src.caps[0] = "changed"
		copy.protos.append(.udp)
		copy.dst[0].ports.last = 443
		copy.dst[0].ips.removeAll()
		#expect(copy != original)
		#expect(original.src.pfxs == [IPPrefix(v4, length: 24)])
		#expect(original.src.pfxs[0].address == v4)
		#expect(original.src.caps == ["testcap"])
		#expect(original.protos == [.tcp])
		#expect(original.dst[0].ports == PortRange(first: 80, last: 80))
		#expect(original.dst[0].ips == [IPPrefix(v6, length: 128)])
		let rules = [original, original]
		#expect(rules[0] == rules[1])
	}

	@Test("Packet metadata preserves each field and address family")
	func packetInfo() {
		let original = PacketInfo(
			src: .v4([1, 2, 3, 4]),
			dst: .v4([5, 6, 7, 8]),
			ipProto: .tcp,
			port: 80
		)
		var copy = original
		copy.src = .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		copy.dst = original.src
		copy.ipProto = IpProto(-41239)
		copy.port = .max
		#expect(original.src == .v4([1, 2, 3, 4]))
		#expect(original.dst == .v4([5, 6, 7, 8]))
		#expect(original.ipProto == .tcp)
		#expect(original.port == 80)
		#expect(copy != original)
		#expect(!copy.src.isIPv4)
		#expect(copy.ipProto.rawValue == -41239)
		#expect(copy.port == .max)
	}

	@Test("Rule values can cross isolation boundaries")
	func sendability() async {
		let original = Rule(src: SrcMatch(caps: ["testcap"]), protos: [.tcp])
		let copy = await withTaskGroup(of: Rule.self, returning: Rule.self) { group in
			group.addTask { original }
			return await group.next()!
		}
		#expect(copy == original)
	}
}
