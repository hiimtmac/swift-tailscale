// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Compatibility
import Testing

@Suite("BART traversal fast-path behavior")
struct TraversalSwiftTests {
	@Test func localMatchesAgreeWithIndependentCoverage() {
		// Empty, root-only, dense, and sparse sets exercise every query octet.
		// Compute expected coverage from address bits, independently of LPM masks.
		for population in 0..<7 {
			var node = Node<Int>()
			var stored: [(index: UInt8, network: UInt8, length: UInt8)] = []
			for length: UInt8 in 0...7 {
				for subnet in 0..<(1 << Int(length)) {
					let index = UInt8((1 << Int(length)) + subnet)
					let present =
						population == 1
						? index == 1
						: population == 2 || (population >= 3 && (Int(index) * 73 + population) % 11 == 0)
					if present {
						let network = UInt8(subnet << (8 - Int(length)))
						stored.append((index, network, length))
						node.prefixes.insert(index, Int(index))
					}
				}
			}
			for octet in 0..<256 {
				let expected = stored.filter { route in
					octet >> (8 - Int(route.length)) == Int(route.network) >> (8 - Int(route.length))
				}.sorted { $0.length > $1.length }.map { Int($0.index) }
				var actual: [Int] = []
				node.forEachMatchingPrefix(UInt8(octet)) { index, value in
					#expect(Int(index.rawValue) == value)
					actual.append(value)
				}
				#expect(actual == expected)
			}
		}
	}

	@Test func emptyLocalPrefixesStillVisitChildrenAndNilMatches() {
		var table = SimpleTable<Int?>()
		// This creates a long chain with empty prefix arrays above two fringes.
		table.insert(IPPrefix.pfx("2001:db8::1/128"), nil)
		table.insert(IPPrefix.pfx("2001:db8::2/128"), 2)
		for (text, expected) in [
			("2001:db8::1", [nil] as [Int?]), ("2001:db8::2", [2]), ("2001:db8::3", []),
		] {
			var actual: [Int?] = []
			table.forEachMatch(IPAddress.ip(text)) { actual.append($0) }
			#expect(actual == expected)
		}
	}

	@Test func localPrefixTypedExitPreservesOrderAndStorage() {
		enum Stop: Error { case done }
		var node = Node<UniqueBox<Int>>()
		node.prefixes.insert(1, UniqueBox(0))
		node.prefixes.insert(3, UniqueBox(1))
		node.prefixes.insert(255, UniqueBox(7))
		var visited: [Int] = []
		do {
			try node.forEachMatchingPrefix(255) { _, box throws(Stop) in
				visited.append(box.value)
				if box.value == 1 { throw .done }
			}
			Issue.record("expected typed early exit")
		} catch {
			#expect(error == .done)
		}
		#expect(visited == [7, 1])
		visited = []
		node.forEachMatchingPrefix(255) { _, box in visited.append(box.value) }
		#expect(visited == [7, 1, 0])
	}

	@Test func compressionKeepsSurvivingPrefixAndSiblingPaths() {
		// Exercise each reconstruction depth, both partial prefixes and fringes,
		// and preservation of an existing compressed leaf's complete prefix.
		for ipv4 in [true, false] {
			let width = ipv4 ? 4 : 16
			let address: IPAddress =
				ipv4
				? .v4([173, 91, 207, 255])
				: .v6([173, 91, 207, 255, 173, 91, 207, 255, 173, 91, 207, 255, 173, 91, 207, 255])
			for depth in 1..<width {
				for offset in [0, 3, 8] {
					let survivor = IPPrefix(address, length: UInt8(depth * 8 + offset)).truncated
					let removed = IPPrefix(address, length: UInt8(depth * 8 + (offset == 8 ? 7 : 8)))
						.truncated
					var table = SimpleTable<Int>()
					table.insert(survivor, 1)
					table.insert(removed, 2)
					table.insert(
						IPPrefix(
							ipv4 ? .v4([1, 0, 0, 0]) : .v6([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
							length: 8
						),
						3
					)
					#expect(table.remove(removed) == 2)
					#expect(table.lookupPrefixExact(survivor) == 1)
					#expect(table.count == 2)
					let shape = table.root.routeShape()
					#expect(shape == (offset == 0 && depth == 1 ? [0, 0, 2] : [0, 1, 1]))
					table.root.children.withValue(at: 173) { child in
						switch child {
						case .leaf(let prefix, let value):
							#expect(prefix == survivor)
							#expect(value == 1)
						case .fringe(let value):
							#expect(survivor.length == 8)
							#expect(value == 1)
						case .path: Issue.record("singleton route was not compressed")
						}
					}
				}
			}
		}
	}
}
