// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_array256/src/lib.rs and README.md.

import Testing

@testable import Bits

@Suite("ts_array256::test")
struct Array256Tests {
	private func filled() -> Array256<UInt8> {
		var array = Array256<UInt8>()
		for i in UInt8.min...UInt8.max {
			let previous = array.insert(i, i)
			#expect(previous == nil)
		}
		return array
	}

	@Test("new_array")
	func newArray() {
		let array = Array256<Void>()
		#expect(array.count == 0)
		#expect(array.isEmpty == true)
	}

	@Test("len")
	func length() {
		var array = filled()
		#expect(array.count == 256)
		let previous = array.insert(255, 255)
		#expect(previous == 255)
		#expect(array.count == 256)
		for i in UInt8(0)..<128 {
			let removed = array.remove(i)
			#expect(removed == i)
		}
		#expect(array.count == 128)
	}

	// Exhaust the complete u8 domain of the upstream property tests.
	@Test("get_remove", arguments: UInt8.min...UInt8.max)
	func getRemove(i: UInt8) {
		var array = filled()
		let before = array.get(i)
		#expect(before == i)
		let removed = array.remove(i)
		#expect(removed == i)
		let after = array.get(i)
		#expect(after == nil)
	}

	@Test("remove_empty", arguments: UInt8.min...UInt8.max)
	func removeEmpty(i: UInt8) {
		var array = Array256<UInt8>.empty
		let removed = array.remove(i)
		#expect(removed == nil)
	}
}

@Suite("ts_array256::doc")
struct Array256DocumentationTests {
	@Test("README")
	func example() {
		var array = Array256<Int>()
		array.insert(0, 1234)
		let first = array.get(0)
		let missing = array.get(123)
		#expect(first == 1234)
		#expect(missing == nil)
		array.withMutableValue(at: 0) { $0 += 1 }
		let incremented = array.get(0)
		#expect(incremented == 1235)
		array.insert(3, 555)
		let indices: InlineArray<5, Int> = [0, 1, 2, 3, 4]
		let mask = Bitset256(bits: indices.span)
		#expect(array.intersectionTop(mask) == 3)
		let occupied: InlineArray<2, Int> = [0, 3]
		#expect(mask & array.bitset == Bitset256(bits: occupied.span))
	}
}
