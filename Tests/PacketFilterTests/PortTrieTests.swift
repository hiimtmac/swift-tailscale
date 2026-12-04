// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1.

import BART
import Compatibility
import Testing

@testable import PacketFilter

@Suite("ts_bart_packetfilter::port_trie::port_prefix::test")
struct PortPrefixTests {
	@Test("basic") func basic() {
		for length: UInt8 in [16, 15] {
			let prefix = PortPrefix(port: 32, length: length)
			#expect(prefix.start == 32)
			#expect(prefix.end == (length == 16 ? 32 : 33))
		}
	}

	@Test("iter") func iter() {
		#expect(
			Array(PortPrefixes(PortRange(first: 32, last: 32))) == [PortPrefix(port: 32, length: 16)]
		)
		#expect(
			Array(PortPrefixes(PortRange(first: 32, last: 33))) == [PortPrefix(port: 32, length: 15)]
		)
		#expect(
			Array(PortPrefixes(PortRange(first: 32, last: 34))) == [
				PortPrefix(port: 32, length: 15), PortPrefix(port: 34, length: 16),
			]
		)
		#expect(
			Array(PortPrefixes(PortRange(first: 65534, last: 65535))) == [
				PortPrefix(port: 65534, length: 15)
			]
		)
		#expect(
			Array(PortPrefixes(PortRange(first: 0, last: 65535))) == [PortPrefix(port: 0, length: 0)]
		)
	}

	@Test("iter_0_2") func iterZeroTwo() {
		checkRange(0, 2)
	}

	@Test("singleton") func singleton() {
		for port in UInt16.min...UInt16.max {
			let p = PortPrefix(port: port, length: 16)
			#expect(p.start == port && p.end == port)
			#expect(Array(PortPrefixes(PortRange(first: port, last: port))) == [p])
		}
	}

	@Test("pairs") func pairs() {
		for port in stride(from: 0, through: 65534, by: 2) {
			let p = PortPrefix(port: UInt16(port), length: 15)
			#expect(p.start == UInt16(port) && p.end == UInt16(port + 1))
		}
	}

	@Test("prefix_form_roundtrips") func roundtrips() {
		for port: UInt16 in [0, 1, 32, 2351, 32768, 65535] {
			for length in UInt8(0)...16 {
				let p = PortPrefix(port: port, length: length)
				#expect(p.start == port & (UInt16.max << (16 - length)))
				#expect(p.length == length)
			}
		}
	}

	@Test("range_correct_size") func size() {
		for port: UInt16 in [0, 1, 2351, 65535] {
			for length in UInt8(0)...16 {
				let p = PortPrefix(port: port, length: length)
				#expect(Int(p.end) - Int(p.start) + 1 == 1 << (16 - length))
			}
		}
	}

	@Test("iter_correct") func correct() {
		var rng = FilterRandom()
		for _ in 0..<2000 {
			let a = UInt16(rng.next(65536))
			let b = UInt16(rng.next(65536))
			checkRange(min(a, b), max(a, b))
		}
	}

	/// v0.6.1 saturated these spans to `/0`, granting the excluded port.
	@Test("Near-full ranges keep exact bounds") func nearFullRange() {
		checkRange(0, 65534)
		checkRange(1, 65535)
		#expect(Array(PortPrefixes(PortRange(first: 0, last: 65535))) == [PortPrefix(port: 0, length: 0)])
		#expect((Array(PortPrefixes(PortRange(first: 5, last: 4))).isEmpty) == true)
	}

	private func checkRange(
		_ first: UInt16,
		_ last: UInt16
	) {
		var next = Int(first)
		for p in PortPrefixes(PortRange(first: first, last: last)) {
			#expect(Int(p.start) == next)
			next = Int(p.end) + 1
		}
		#expect(next == Int(last) + 1)
	}
}

@Suite("ts_bart_packetfilter::port_trie::test")
struct PortTrieTests {
	@Test("basic") func basic() {
		var trie = PortTrie<Int>()
		trie.modify(PortRange(first: 80, last: 80)) { value in
			let absent = value == nil
			#expect(absent)
			return .insert(1)
		}
		check(trie, 80, [1])
		trie.modify(PortRange(first: 70, last: 90)) { value in
			let absent = value == nil
			#expect(absent)
			return .insert(2)
		}
		for (port, expected): (UInt16, [Int]) in [
			(80, [1, 2]), (69, []), (91, []), (90, [2]), (70, [2]), (81, [2]), (79, [2]),
		] {
			check(trie, port, expected)
		}
	}

	@Test("size") func size() {
		#expect(MemoryLayout<PortTrie<Int>>.size > 0)
	}

	@Test("noncopyable mutation, segment traversal and removal")
	func ownership() {
		var trie = PortTrie<UniqueBox<Int>>()
		let range = PortRange(first: 70, last: 90)
		trie.modify(range) { _ in .insert(UniqueBox(1)) }
		trie.modify(range) { entry in
			if var entry = consume entry { entry.value.value += 1 }
			return .noop
		}
		var segments: [PortRange] = []
		trie.forEachEntry { range, value in
			segments.append(range)
			#expect(value.value == 2)
		}
		#expect(segments.sorted { $0.first < $1.first } == Array(PortPrefixes(range)).map(\.range))
		trie.modify(range) { _ in .remove }
		var visits = 0
		trie.forEachMatch(80) { _ in visits += 1 }
		#expect(visits == 0)
		trie.clear()
	}

	private func check(
		_ trie: borrowing PortTrie<Int>,
		_ port: UInt16,
		_ expected: [Int]
	) {
		var values: [Int] = []
		trie.forEachMatch(port) { values.append($0) }
		#expect(values.sorted() == expected)
	}
}
