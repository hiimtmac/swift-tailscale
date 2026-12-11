// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1.

import BART
import Bits
import Compatibility

@testable import PacketFilter

struct FilterRandom {
	var state: UInt64 = 0x571f_56

	mutating func next(_ limit: Int) -> Int {
		state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
		return Int((state >> 32) % UInt64(limit))
	}
}

extension IndexedStorage where Value: ~Copyable {
	var integrityIsValid: Bool {
		let occupied = Set(ids.values)
		guard occupied.count == ids.count else { return false }
		for i in 0..<slots.count {
			if occupied.contains(i) != (slots[i] != nil) || occupied.contains(i) == freelist.test(i) {
				return false
			}
		}
		return ids.values.allSatisfy { $0 < slots.count } && (freelist.lastSet ?? -1) < slots.count
	}
}
extension CapLookup { var integrityIsValid: Bool { storage.integrityIsValid } }
extension DstMatchLookup { var integrityIsValid: Bool { entries.integrityIsValid } }
extension BartFilter {
	var integrityIsValid: Bool {
		guard caps.integrityIsValid, dsts.integrityIsValid, protos.integrityIsValid else {
			return false
		}
		for (name, entry) in rulesets {
			for (id, rule) in zip(entry.ids, entry.rules) {
				guard ruleNames[id].map(FilterString.init) == name else { return false }
				for proto in rule.protos {
					guard protos.withValue(proto, { $0.test(id) }) == true else { return false }
				}
				for cap in rule.src.caps {
					guard caps.storage.withValue(FilterString(cap), { $0.test(id) }) == true else {
						return false
					}
				}
				for prefix in rule.src.pfxs {
					guard srcs.withPrefixExact(prefix, { $0.test(id) }) == true else { return false }
				}
				for dst in rule.dst {
					guard dsts.entries.ids[DestinationKey(rule: id, dst: dst)] != nil else { return false }
				}
			}
		}
		let ids = rulesets.values.flatMap(\.ids)
		guard Set(ids).count == ids.count else { return false }
		for i in 0..<ruleNames.count {
			if ids.contains(i) != (ruleNames[i] != nil) || ids.contains(i) == freelist.test(i) {
				return false
			}
		}
		return ids.allSatisfy { $0 < ruleNames.count } && (freelist.lastSet ?? -1) < ruleNames.count
	}
}

extension IPAddress {
	// Text is decoded only at runtime; no Foundation or giant compiler expressions.
	static func filterIP(_ text: String) -> IPAddress {
		if !text.contains(":") {
			let parts = text.split(separator: ".").map { UInt8($0)! }
			return .v4([parts[0], parts[1], parts[2], parts[3]])
		}
		let halves = text.split(separator: ":", omittingEmptySubsequences: false)
		var groups: [UInt16] = []
		var expanded = false
		let missing = 8 - halves.filter { !$0.isEmpty }.count
		for part in halves {
			if part.isEmpty {
				if !expanded {
					groups += Array(repeating: 0, count: missing)
					expanded = true
				}
			} else {
				groups.append(UInt16(part, radix: 16)!)
			}
		}
		var bytes = InlineArray<16, UInt8>(repeating: 0)
		for i in 0..<8 {
			bytes[2 * i] = UInt8(groups[i] >> 8)
			bytes[2 * i + 1] = UInt8(truncatingIfNeeded: groups[i])
		}
		return .v6(bytes)
	}
}

extension IPPrefix {
	static func filterPrefix(_ text: String) -> IPPrefix {
		let parts = text.split(separator: "/")
		let address = IPAddress.filterIP(String(parts[0]))
		return IPPrefix(
			address,
			length: parts.count == 2 ? UInt8(parts[1])! : (address.isIPv4 ? 32 : 128)
		)
	}
}

extension DstMatch {
	static func filterDst(
		_ ips: [String],
		_ first: UInt16 = 0,
		_ last: UInt16 = 0
	) -> DstMatch {
		DstMatch(ports: PortRange(first: first, last: last), ips: ips.map(IPPrefix.filterPrefix))
	}
}

extension Rule {
	static func filterRule(
		_ src: [String] = ["0.0.0.0/0"],
		caps: [String] = [""],
		protos: [IpProto] = [IpProto(0)],
		dst: [DstMatch] = [DstMatch.filterDst(["0.0.0.0/0"])]
	) -> Rule {
		Rule(src: SrcMatch(pfxs: src.map(IPPrefix.filterPrefix), caps: caps), protos: protos, dst: dst)
	}
}

extension PacketInfo {
	static func filterPacket(
		_ src: String = "1.2.3.4",
		_ dst: String = "5.6.7.8",
		_ port: UInt16 = 0,
		_ proto: IpProto = IpProto(0)
	) -> PacketInfo {
		PacketInfo(src: IPAddress.filterIP(src), dst: IPAddress.filterIP(dst), ipProto: proto, port: port)
	}
}
