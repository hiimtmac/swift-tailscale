// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1 ts_bart/src/iptrie/util.rs.

import BART
import Testing

@Suite("ts_bart::iptrie::util::test")
struct PathTests {
	@Test("bart_examples_cidr_from_path")
	func prefixes() {
		check(prefixPathCases, fringe: false)
	}

	@Test("bart_examples_cidr_for_fringe")
	func fringes() {
		check(fringePathCases, fringe: true)
	}

	private func check(
		_ rows: String,
		fringe: Bool
	) {
		for row in rows.split(separator: "\n") {
			let fields = row.split(separator: "|", omittingEmptySubsequences: false)
			let path = fields[0].split(separator: ",").map { UInt8($0)! }
			let depth = Int(fields[1])!
			let ipv4 = fields[2] == "1"
			let index = UInt8(fields[3])!
			let actual =
				fringe
				? IPPrefix.fringePrefix(path.span, depth: depth, ipv4: ipv4, octet: index)
				: IPPrefix.prefixFromPath(path.span, depth: depth, ipv4: ipv4, index: BaseIndex(index))
			#expect(actual == IPPrefix.pfx(String(fields[4])), "\(row)")
		}
	}
}
