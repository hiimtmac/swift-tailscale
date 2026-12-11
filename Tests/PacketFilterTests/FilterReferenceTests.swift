// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Replays exact results from the pinned, unmodified Rust evaluators.

import BART
import Testing

@testable import PacketFilter

@Suite("Rust filter differential transcripts")
struct FilterReferenceTests {
	@Test("map and BART matching names, grants, and state transitions")
	func replay() {
		var map = MapFilter()
		var bart = BartFilter()
		var rustDivergences = 0
		for (offset, line) in FilterReferenceCases.transcript.split(separator: "\n").enumerated() {
			let fields = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
			switch fields[0] {
			case "I":
				let name = text(fields[1])
				let rules = rules(fields[2])
				map.insert(name, rules: rules)
				bart.insert(name, rules: rules)
			case "R":
				map.remove(text(fields[1]))
				bart.remove(text(fields[1]))
			case "C":
				map.clear()
				bart.clear()
			case "U":
				let legacy = fields[1] == "~" ? nil : rules(fields[1])
				let updates = fields.dropFirst(2).filter { !$0.isEmpty }.map { field in
					let parts = field.split(separator: "=", omittingEmptySubsequences: false).map(String.init)
					return FilterUpdate(name: text(parts[0]), rules: parts[1] == "~" ? nil : rules(parts[1]))
				}
				map.applyUpdate(packetFilter: legacy, updates: updates)
				bart.applyUpdate(packetFilter: legacy, updates: updates)
			case "Q":
				let packet = PacketInfo.filterPacket(
					fields[1],
					fields[2],
					UInt16(fields[4])!,
					IpProto(Int64(fields[3])!)
				)
				let caps = list(fields[5]).map(text)
				let expectedMap = fields[6] == "~" ? nil : FilterString(text(fields[6]))
				let expectedBart = fields[7] == "~" ? nil : FilterString(text(fields[7]))
				#expect(
					map.matchFor(packet, caps: caps.span).map(FilterString.init) == expectedMap,
					"record \(offset)"
				)
				#expect(map.matches(packet, caps: caps.span) == (expectedMap != nil), "record \(offset)")
				// Swift BART grants what the map evaluator (and Go) grants. Where the
				// pinned Rust BART differs, its recorded result stays as evidence.
				#expect(bart.matches(packet, caps: caps.span) == (expectedMap != nil), "record \(offset)")
				// Names come from the lowest matching rule ID. Extra source candidates
				// can select a lower rule than pinned Rust did; that ruleset must then
				// grant the packet on its own.
				let name = bart.matchFor(packet, caps: caps.span)
				if name.map(FilterString.init) != expectedBart {
					rustDivergences += 1
					if let name, let entry = bart.rulesets[FilterString(name)] {
						var single = MapFilter()
						single.insert(name, rules: entry.rules)
						let granted = single.matches(packet, caps: caps.span)
						#expect(granted, "record \(offset)")
					}
				}
			default: Issue.record("Unknown record \(offset): \(line)")
			}
		}
		// The transcript retains the reference's source-prefix and port quirks.
		#expect(rustDivergences > 0)
	}

	private func text(_ hex: String) -> String {
		if hex == "_" { return "" }
		let chars = Array(hex.utf8)
		let bytes = stride(from: 0, to: chars.count, by: 2).map { index in
			UInt8(String(decoding: chars[index..<index + 2], as: UTF8.self), radix: 16)!
		}
		return String(decoding: bytes, as: UTF8.self)
	}

	private func list(_ string: String) -> [String] {
		string == "-"
			? [] : string.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
	}

	private func rules(_ string: String) -> Ruleset {
		if string == "-" { return [] }
		return string.split(separator: "!").map { rule in
			let parts = rule.split(separator: ";").map(String.init)
			let dsts: [DstMatch] =
				parts[3] == "-"
				? []
				: parts[3].split(separator: "^").map { dst in
					let fields = dst.split(separator: "@").map(String.init)
					let ports = fields[1].split(separator: ":").map { UInt16($0)! }
					return DstMatch.filterDst(list(fields[0]), ports[0], ports[1])
				}
			return Rule(
				src: SrcMatch(pfxs: list(parts[0]).map(IPPrefix.filterPrefix), caps: list(parts[1]).map(text)),
				protos: list(parts[2]).map { IpProto(Int64($0)!) },
				dst: dsts
			)
		}
	}
}
