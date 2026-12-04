// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Compile the complete evaluator with the selected platform storage backend.
import BART
import PacketFilter

// Compile actual state mutation and packet evaluation across the module boundary.
public func exercisePacketFilterEvaluation(
	_ octet: UInt8,
	protocolValue: Int64
) -> Int {
	let ip = IPAddress.v4([10, 0, 0, octet])
	let packet = PacketInfo(src: ip, dst: ip, ipProto: IpProto(protocolValue), port: 80)
	let rule = Rule(
		src: SrcMatch(pfxs: [IPPrefix(ip, length: 24)], caps: ["cap"]),
		protos: [packet.ipProto],
		dst: [DstMatch(ports: PortRange(first: 70, last: 90), ips: [IPPrefix(ip, length: 24)])]
	)
	var map = MapFilter()
	var bart = BartFilter()
	map.applyUpdate(packetFilter: [rule])
	bart.applyUpdate(packetFilter: [rule])
	let accepted = map.matches(packet) && bart.matches(packet, caps: ["cap"].span)
	bart.remove("base")
	map.clear()
	bart.insert("again", rules: [rule])
	bart.clear()
	return accepted && !bart.matches(packet) && !map.matches(packet) ? 1 : 0
}

// Exercise high rule IDs, overlapping routes, removed slots and ID reuse with
// the actual selected backend. MapFilter is an independent matching control.
public func exercisePacketFilterSlotReuse(_ octet: UInt8) -> Int {
	var map = MapFilter()
	var bart = BartFilter()
	let base = IPAddress.v4([10, octet, 0, 1])
	let broad = IPPrefix(base, length: 24)
	for id in 0..<160 {
		let exact = IPPrefix(IPAddress.v4([10, octet, 0, UInt8(id)]), length: 32)
		let rule = Rule(
			src: SrcMatch(pfxs: [broad, exact], caps: []),
			protos: [.tcp],
			dst: [DstMatch(ports: PortRange(first: UInt16(1000 + id), last: UInt16(1000 + id)), ips: [broad, exact])]
		)
		map.insert("rule-\(id)", rules: [rule])
		bart.insert("rule-\(id)", rules: [rule])
	}
	var checks = 0
	for phase in 0..<3 {
		if phase == 1 {
			for id in stride(from: 0, to: 160, by: 2) {
				map.remove("rule-\(id)")
				bart.remove("rule-\(id)")
			}
		} else if phase == 2 {
			for id in stride(from: 0, to: 160, by: 2) {
				let rule = Rule(
					src: SrcMatch(pfxs: [broad], caps: []),
					protos: [.tcp],
					dst: [DstMatch(ports: PortRange(first: UInt16(1000 + id), last: UInt16(1000 + id)), ips: [broad])]
				)
				map.insert("replacement-\(id)", rules: [rule])
				bart.insert("replacement-\(id)", rules: [rule])
			}
		}
		for port in 999...1160 {
			let packet = PacketInfo(src: base, dst: base, ipProto: .tcp, port: UInt16(port))
			let id = port - 1000
			let expected = id >= 0 && id < 160 && (phase != 1 || !id.isMultiple(of: 2))
			guard map.matches(packet) == expected, bart.matches(packet) == expected else { return 0 }
			checks += 1
		}
	}
	let sixth = IPAddress.v6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, octet])
	let sixthRule = Rule(
		src: SrcMatch(pfxs: [IPPrefix(sixth, length: 32)], caps: []),
		protos: [.tcp],
		dst: [DstMatch(ports: PortRange(first: 80, last: 80), ips: [IPPrefix(sixth, length: 128)])]
	)
	map.insert("ipv6", rules: [sixthRule])
	bart.insert("ipv6", rules: [sixthRule])
	let packet = PacketInfo(src: sixth, dst: sixth, ipProto: .tcp, port: 80)
	guard map.matches(packet), bart.matches(packet) else { return 0 }
	map.clear()
	bart.clear()
	guard !map.matches(packet), !bart.matches(packet) else { return 0 }
	return checks + 2
}
