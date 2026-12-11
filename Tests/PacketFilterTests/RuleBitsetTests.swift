// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import PacketFilter

@Suite("PacketFilter rule-bitset boundaries")
struct RuleBitsetTests {
	@Test("mixed inline and large members agree with Set through repeated edits")
	func model() {
		var bits = RuleBitset()
		var expected: Set<Int> = []
		var state: UInt64 = 17
		for step in 0..<4000 {
			state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
			let bit = Int(state >> 32) % 4097
			switch step % 11 {
			case 0, 1, 2, 3, 4:
				bits.set(bit)
				expected.insert(bit)
			case 5, 6:
				bits.clear(bit)
				expected.remove(bit)
			case 7:
				bits.zeroFrom(bit)
				expected = expected.filter { $0 < bit }
			case 8, 9:
				var other = RuleBitset()
				let members = [0, 1, 63, 64, 65, 127, 128, bit, 4096]
				for member in members { other.set(member) }
				if step % 11 == 8 {
					bits.formUnion(other)
					expected.formUnion(members)
				} else {
					bits.formIntersection(other)
					expected.formIntersection(members)
				}
			default:
				bits.clearAll()
				expected.removeAll()
			}
			#expect(bits.filterBits() == expected.sorted())
			#expect(bits.countOnes == expected.count)
			#expect(bits.isEmpty == expected.isEmpty)
			#expect(bits.firstSet == expected.min())
			#expect(bits.lastSet == expected.max())
			#expect(bits.test(bit) == expected.contains(bit))
		}
	}

	@Test(
		"inclusive suffix removal at the inline boundary",
		arguments: [0, 1, 63, 64, 65, 127, 128, 4097]
	)
	func boundary(end: Int) {
		var bits = RuleBitset()
		let members = [0, 1, 63, 64, 65, 127, 128, 4096]
		for bit in members { bits.set(bit) }
		bits.zeroFrom(end)
		#expect(bits.filterBits() == members.filter { $0 < end })
		bits.clearAll()
		bits.set(63)
		#expect(bits.filterBits() == [63])
		bits.set(64)
		#expect(bits.filterBits() == [63, 64])
	}
}

extension RuleBitsetTests {
	@Test("owned iteration retains both portions while the source changes")
	func iterationSnapshot() {
		var bits = RuleBitset()
		for bit in [0, 63, 64, 4096] { bits.set(bit) }
		var iterator = bits.bits().makeIterator()
		#expect(iterator.next() == 0)
		bits.clearAll()
		bits.set(65)
		#expect(iterator.next() == 63)
		#expect(iterator.next() == 64)
		#expect(iterator.next() == 4096)
		#expect(iterator.next() == nil)
		#expect(bits.filterBits() == [65])
	}
}
