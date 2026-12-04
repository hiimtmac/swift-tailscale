// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Compatibility
import Testing

@Suite("BART Rust differential transcripts")
struct ReferenceTests {
	@Test(arguments: BARTReferenceCases.scenarios.indices)
	func replay(scenario: Int) {
		let lines = BARTReferenceCases.scenarios[scenario].split(separator: "\n")
		let header = lines[0].split(separator: "|")
		if header[1] == "simple" {
			var table = SimpleTable<Int>()
			compare(lines.dropFirst(), name: header[0], table: &table)
		} else {
			#expect(header[1] == "split")
			var table = Table<Int>()
			compare(lines.dropFirst(), name: header[0], table: &table)
		}
	}

	private func compare<T: ReferenceTable & ~Copyable>(
		_ lines: ArraySlice<Substring>,
		name: Substring,
		table: inout T
	) {
		#expect(!lines.isEmpty)
		for (step, line) in lines.enumerated() {
			let fields = line.split(separator: "|", omittingEmptySubsequences: false)
			let actual: String
			switch fields[0] {
			case "I":
				precondition(fields.count == 4)
				actual =
					ReferenceTests.optionalText(table.insert(ReferenceTests.prefix(fields[1]), Int(fields[2])!)) + ";"
					+ table.counts
			case "R":
				precondition(fields.count == 3)
				actual =
					ReferenceTests.optionalText(table.remove(ReferenceTests.prefix(fields[1]))) + ";" + table.counts
			case "M":
				precondition(fields.count == 6)
				var seen: Int?
				var calls = 0
				let old = table.modify(ReferenceTests.prefix(fields[1])) { entry in
					calls += 1
					if var entry = consume entry {
						seen = entry.value
						entry.value += Int(fields[4])!
					}
					switch fields[2] {
					case "I": return .insert(Int(fields[3])!)
					case "R": return .remove
					case "N": return .noop
					default: preconditionFailure("unknown modification")
					}
				}
				actual =
					"\(calls);\(ReferenceTests.optionalText(seen));\(ReferenceTests.optionalText(old));\(table.counts)"
			case "A":
				precondition(fields.count == 3)
				let query = ReferenceTests.address(fields[1])
				var matches: [String] = []
				table.forEachMatch(query) { matches.append(String($0)) }
				actual =
					"\(table.contains(query));\(ReferenceTests.optionalText(table.lookup(query)));\(ReferenceTests.joined(matches))"
			case "P", "Q":
				precondition(fields.count == 3)
				let query = ReferenceTests.prefix(fields[1])
				let match = table.lookupPrefixLPM(query)
				let lpm = match.map { ReferenceTests.prefixText($0.prefix) + "=" + String($0.value) } ?? "-"
				// Q deliberately omits exact lookup for Rust's known mixed-stack panic.
				let exact = fields[0] == "P" ? ReferenceTests.optionalText(table.lookupPrefixExact(query)) : "omitted"
				actual = "\(exact);\(ReferenceTests.optionalText(table.lookupPrefix(query)));\(lpm)"
			case "C":
				precondition(fields.count == 2)
				table.clear()
				actual = table.counts
			case "D":
				precondition(fields.count == 2)
				actual = table.descendants()
			default: preconditionFailure("unknown transcript operation: \(fields[0])")
			}
			#expect(actual == fields.last!, "\(name), step \(step + 1): \(line)")
		}
	}
}

// Test-only abstraction: replay identical operations without copying either table.
private protocol ReferenceTable: ~Copyable {
	var counts: String { get }

	mutating func insert(
		_ prefix: IPPrefix,
		_ value: consuming Int
	) -> Int?

	mutating func remove(_ prefix: IPPrefix) -> Int?

	mutating func modify(
		_ prefix: IPPrefix,
		_ body: (consuming MutableRef<Int>?) -> RouteModification<Int>
	) -> Int?

	mutating func clear()

	func contains(_ address: IPAddress) -> Bool

	func lookup(_ address: IPAddress) -> Int?

	func lookupPrefixExact(_ prefix: IPPrefix) -> Int?

	func lookupPrefix(_ prefix: IPPrefix) -> Int?

	func lookupPrefixLPM(_ prefix: IPPrefix) -> (prefix: IPPrefix, value: Int)?

	func forEachMatch<E: Error>(
		_ address: IPAddress,
		_ body: (borrowing Int) throws(E) -> Void
	) throws(E)

	func descendants() -> String
}

extension SimpleTable: ReferenceTable where Value == Int {
	fileprivate var counts: String { String(count) }

	fileprivate func descendants() -> String {
		var children = ["-:N:" + ReferenceTests.localPrefixes(root)]
		root.forEachDescendant { path, child in
			let pathText = path.indices.map { ReferenceTests.hexByte(path[$0]) }.joined()
			switch child {
			case .path(let box): children.append(pathText + ":N:" + ReferenceTests.localPrefixes(box.value))
			case .leaf(let prefix, let value):
				children.append(pathText + ":L:" + ReferenceTests.prefixText(prefix) + "=" + String(value))
			case .fringe(let value): children.append(pathText + ":F:" + String(value))
			}
		}
		var nodes: [String] = []
		root.forEachDescendantNode(includeSelf: true) { path, _ in
			nodes.append(path.isEmpty ? "-" : path.indices.map { ReferenceTests.hexByte(path[$0]) }.joined())
		}
		return children.joined(separator: ";") + "/" + nodes.joined(separator: ",")
	}
}

extension Table: ReferenceTable where Value == Int {
	fileprivate var counts: String { "\(count),\(count4),\(count6)" }

	fileprivate func descendants() -> String {
		preconditionFailure("split-stack roots are not exposed in Swift; use SimpleTable transcripts")
	}
}

extension ReferenceTests {
	fileprivate static func localPrefixes(_ node: borrowing Node<Int>) -> String {
		var entries: [String] = []
		node.prefixes.forEachEntry { index, value in entries.append("\(index)=\(value)") }
		return ReferenceTests.joined(entries)
	}

	fileprivate static func optionalText(_ value: Int?) -> String {
		value.map { String($0) } ?? "-"
	}

	fileprivate static func joined(_ values: [String]) -> String {
		values.isEmpty ? "-" : values.joined(separator: ",")
	}

	fileprivate static func hexByte(_ byte: UInt8) -> String {
		(byte < 16 ? "0" : "") + String(byte, radix: 16)
	}

	fileprivate static func prefixText(_ prefix: IPPrefix) -> String {
		(0..<prefix.address.byteCount).map { ReferenceTests.hexByte(prefix.address[$0]) }.joined()
			+ "/" + String(prefix.length)
	}

	fileprivate static func address(_ text: Substring) -> IPAddress {
		precondition(text.count == 8 || text.count == 32)
		let chars = Array(text.utf8)

		func byte(_ i: Int) -> UInt8 {
			UInt8(String(decoding: chars[i * 2..<i * 2 + 2], as: UTF8.self), radix: 16)!
		}

		return chars.count == 8 ? .v4(InlineArray { byte($0) }) : .v6(InlineArray { byte($0) })
	}

	fileprivate static func prefix(_ text: Substring) -> IPPrefix {
		let parts = text.split(separator: "/")
		precondition(parts.count == 2)
		return IPPrefix(ReferenceTests.address(parts[0]), length: UInt8(parts[1])!)
	}
}
