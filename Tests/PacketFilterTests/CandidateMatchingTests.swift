// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import PacketFilter

@Suite("BART candidate matching")
struct CandidateMatchingTests {
	@Test("Reused destination slots preserve rule order and correlated pairs", arguments: [0, 64, 65, 128])
	func reusedSlots(_ preceding: Int) {
		var filter = BartFilter()
		let destination = DstMatch.filterDst(["0.0.0.0/0"], 80, 80)
		let allowed = Rule.filterRule(caps: [], protos: [.tcp], dst: [destination])
		if preceding > 0 {
			filter.insert(
				"ineligible",
				rules: Array(
					repeating: Rule.filterRule(["192.0.2.0/24"], caps: [], protos: [.tcp], dst: [destination]),
					count: preceding
				)
			)
		}
		filter.insert("temporary", rules: [allowed])
		filter.insert("later-rule", rules: [allowed])
		filter.remove("temporary")
		let packet = PacketInfo.filterPacket("1.2.3.4", "5.6.7.8", 80, .tcp)
		// Reuse the lower rule/first destination slots with a nonmatching pair.
		// Its matching second destination is allocated after later-rule's slot.
		filter.insert(
			"lower-rule",
			rules: [
				Rule.filterRule(
					caps: [],
					protos: [.tcp],
					dst: [
						DstMatch.filterDst(["10.0.0.0/8"], 80, 80), destination,
					]
				)
			]
		)
		#expect(filter.matchFor(packet) == "lower-rule")
		#expect((filter.matches(packet)) == true)
		filter.remove("lower-rule")
		#expect(filter.matchFor(packet) == "later-rule")
		// Matching the IP of one pair and the port of another must not grant.
		filter.insert(
			"lower-rule",
			rules: [
				Rule.filterRule(
					caps: [],
					protos: [.tcp],
					dst: [
						DstMatch.filterDst(["10.0.0.0/8"], 80, 80),
						DstMatch.filterDst(["0.0.0.0/0"], 443, 443),
					]
				)
			]
		)
		#expect(filter.matchFor(packet) == "later-rule")
		filter.remove("later-rule")
		#expect((filter.matches(packet)) == false)
		#expect(filter.matchFor(packet) == nil)
		#expect((filter.integrityIsValid) == true)
	}
}
