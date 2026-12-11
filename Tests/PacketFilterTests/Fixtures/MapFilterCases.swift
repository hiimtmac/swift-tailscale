// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_packetfilter.

import BART
import PacketFilter

// Exact operations and outcomes from ts_packetfilter/src/filter/map_impl.rs.
// These are owned test data replayed against the production evaluator, not a test-side filter.
enum MapFilterCases {
	enum Operation {
		case insert(String, Ruleset)
		case check(PacketInfo, caps: [String], match: String?)
	}

	static let src = IPAddress.v4([1, 2, 3, 4])
	static let dst = IPAddress.v4([5, 6, 7, 8])
	static let packet = PacketInfo(src: src, dst: dst, ipProto: .tcp, port: 80)
	static var defaultRule: Rule {
		Rule(
			src: SrcMatch(pfxs: [IPPrefix(src, length: 32)]),
			protos: [.tcp],
			dst: [DstMatch(ports: PortRange(first: 80, last: 80), ips: [IPPrefix(dst, length: 32)])]
		)
	}

	static var empty: [Operation] {
		[
			.check(packet, caps: [], match: nil), .insert("test", []),
			.check(packet, caps: ["testcap"], match: nil),
		]
	}

	static var matchOneIP: [Operation] {
		[
			.insert("test", [defaultRule]), .check(packet, caps: ["testcap"], match: "test"),
			.check(packet, caps: [], match: "test"),
		]
	}

	static var matchOneCap: [Operation] {
		var rule = defaultRule
		rule.src = SrcMatch(caps: ["testcap"])
		return [
			.insert("test", [rule]), .check(packet, caps: ["testcap"], match: "test"),
			.check(packet, caps: [], match: nil),
		]
	}

	static var matchIPOrCap: [Operation] {
		var rule = defaultRule
		rule.src.caps = ["testcap"]
		return [
			.insert("test", [rule]), .check(packet, caps: ["testcap"], match: "test"),
			.check(packet, caps: [], match: "test"),
		]
	}
}
