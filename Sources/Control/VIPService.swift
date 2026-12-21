// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterparts: tailscale.com v1.106.3 tailcfg/tailcfg.go (`VIPService`,
// `ServiceName.Validate`, `ProtoPortRange.MarshalText`), ipn/serve.go
// (`ServiceConfigView.ServicePortRange`) and ipn/ipnlocal/serve.go
// (`vipServicesFromPrefsLocked`, `vipServiceHash`, `handleC2NVIPServicesGet`).

import Crypto

/// A Tailscale Service this node reports to control: Go's
/// `tailcfg.VIPService` for a TCP-mode Service.
package struct VIPService: Equatable, Sendable {
	/// The name with its `svc:` prefix.
	package var name: String
	/// TCP ports with a listener, merged into ranges as Go's
	/// `ServicePortRange` merges them. Empty encodes as `null`.
	package var tcpPorts: [ClosedRange<UInt16>]
	/// Whether control should send new connections for this Service here.
	package var active: Bool

	package init(
		name: String,
		tcpPorts: [ClosedRange<UInt16>] = [],
		active: Bool
	) {
		self.name = name
		self.tcpPorts = tcpPorts
		self.active = active
	}

	/// Go's `ServiceName.Validate`: `svc:` followed by a valid DNS label
	/// (`dnsname.ValidLabel`).
	package static func isValidName(_ name: String) -> Bool {
		guard name.hasPrefix("svc:") else { return false }
		let label = Array(name.utf8.dropFirst(4))
		guard !label.isEmpty, label.count <= 63 else { return false }
		func alphanumeric(_ byte: UInt8) -> Bool {
			(byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z"))
				|| (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z"))
				|| (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
		}
		guard alphanumeric(label[0]), alphanumeric(label[label.count - 1]) else { return false }
		return label.dropFirst().dropLast().allSatisfy { alphanumeric($0) || $0 == UInt8(ascii: "-") }
	}

	/// Go's `ServicePortRange` for TCP handlers: sorted, deduplicated ports
	/// with consecutive ones merged.
	package static func ranges(of ports: some Sequence<UInt16>) -> [ClosedRange<UInt16>] {
		var ranges: [ClosedRange<UInt16>] = []
		for port in Set(ports).sorted() where port > 0 {
			if let last = ranges.last, last.upperBound < .max, port == last.upperBound + 1 {
				ranges[ranges.count - 1] = last.lowerBound...port
			} else {
				ranges.append(port...port)
			}
		}
		return ranges
	}

	/// The object Go's `encoding/json` writes for this value. Validated names
	/// need no escaping.
	var json: String {
		let ports =
			tcpPorts.isEmpty
			? "null"
			: "["
				+ tcpPorts.map { range in
					let text = range.count == 1 ? "\(range.lowerBound)" : "\(range.lowerBound)-\(range.upperBound)"
					return "\"tcp:\(text)\""
				}.joined(separator: ",") + "]"
		return #"{"Name":"\#(name)","Ports":\#(ports),"Active":\#(active)}"#
	}
}

extension [VIPService] {
	/// Go's `vipServiceHash`: the hex SHA-256 of the list as `json.Encoder`
	/// writes it, newline included, or empty for no Services. Control compares
	/// it with `Hostinfo.ServicesHash` to decide when to fetch the list.
	package var servicesHash: String {
		guard !isEmpty else { return "" }
		let text = "[" + map(\.json).joined(separator: ",") + "]\n"
		let digest = SHA256.hash(data: [UInt8](text.utf8))
		let digits = [UInt8]("0123456789abcdef".utf8)
		var hex: [UInt8] = []
		hex.reserveCapacity(SHA256.byteCount * 2)
		for byte in digest {
			hex.append(digits[Int(byte >> 4)])
			hex.append(digits[Int(byte & 0x0f)])
		}
		return String(decoding: hex, as: UTF8.self)
	}

	/// The body of Go's c2n `GET /vip-services` reply,
	/// `tailcfg.C2NVIPServicesResponse`, as `json.Encoder` writes it.
	package var c2nResponseJSON: String {
		let services = isEmpty ? "" : #""VIPServices":["# + map(\.json).joined(separator: ",") + "],"
		return #"{\#(services)"ServicesHash":"\#(servicesHash)"}"# + "\n"
	}
}
