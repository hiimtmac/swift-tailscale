// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

extension BSDMessage {
	var event: NetworkEvent? {
		let id = InterfaceID(source: .bsd, index: UInt64(header.index))
		// RTM_NEWADDR/DELADDR 12/13, RTM_IFINFO/IFINFO2 14/18, else route messages. Address flags:
		// RTA_DST 0x1, RTA_GATEWAY 0x2, RTA_NETMASK 0x4, RTA_IFP 0x10, RTA_IFA 0x20.
		switch header.type {
		case 12, 13:
			return prefix(for: 0x20).map { .addressUpsert(id, $0) }
		case 14, 18:
			guard !isDead, !ignoredInterface,
				case .link(_, _, let name, let hardware) = address(for: 0x10)
			else { return nil }
			return .interfaceUpsert(
				NetworkInterface(
					id: id,
					name: name,
					up: header.flags & 1 != 0,
					mtu: header.mtu == 0 ? nil : header.mtu,
					hardwareAddress: hardware.isEmpty ? nil : hardware,
					metricIPv4: UInt64(header.metric ?? 0),
					metricIPv6: UInt64(header.metric ?? 0)
				)
			)
		case 1...8, 11, 20:
			guard !isDead, !ignoredInterface, let destination = prefix(for: 1) else { return nil }
			var gateways: [IPAddress] = []
			if case .ip(let ip, _) = address(for: 2) { gateways.append(ip) }
			return .routeUpsert(id, NetworkRoute(destination: destination, gateways: gateways))
		default: return nil
		}
	}

	private var isDead: Bool {
		// RTF_UP, and none of RTF_DEAD, RTF_BLACKHOLE or RTF_REJECT.
		header.flags & 1 == 0 || header.flags & (0x2000_0000 | 0x1000 | 8) != 0
	}

	private var ignoredInterface: Bool {
		guard case .link(_, _, let name, _) = address(for: 0x10) else { return false }
		// Exact reference prefixes; the optional colon on llw mirrors its regex.
		for prefix in ["llw", ":llw", "awdl", "ipsec", "gif", "XHC", "anpi", "lo", "utun"]
		where name.hasPrefix(prefix) {
			if name.dropFirst(prefix.count).allSatisfy(\.isNumber) { return true }
		}
		return false
	}

	private func prefix(for flag: UInt32) -> InterfaceAddress? {
		guard case .ip(let ip, _) = address(for: flag), let mask = address(for: 4) else { return nil }
		let length: UInt8?
		switch mask {
		case .ip(let value, _):
			length = value.isIPv4 == ip.isIPv4 ? BSDAddress.prefixLength(value) : nil
		case .prefix(let v4, let v6): length = ip.isIPv4 ? v4 : v6
		case .unspecified: length = 0
		case .link: length = nil
		}
		return length.map { InterfaceAddress(ip, prefixLength: $0) }
	}
}
