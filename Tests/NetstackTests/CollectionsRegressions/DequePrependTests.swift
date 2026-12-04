// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DequeModule
import Testing

// The standard Sequence adapter yields one element per borrowed span. Combining
// Iterable with Collection selects the provider's exact-count prepend overload.
// That overload needs the native Swift.Iterable, so these run on Apple 27+ runtimes.
@available(anyAppleOS 27, *)
private struct SegmentedValues: RandomAccessCollection, Iterable {
	let values: [Int]
	var startIndex: Int { values.startIndex }
	var endIndex: Int { values.endIndex }
	subscript(index: Int) -> Int { values[index] }
	func index(after index: Int) -> Int { index + 1 }
	func index(before index: Int) -> Int { index - 1 }
}

@Suite("Collections multi-span prepend regression")
struct DequePrependTests {
	@available(anyAppleOS 27, *)
	@Test("RigidDeque copies every span and preserves its suffix", arguments: [0, 1, 3, 7])
	func rigid(count: Int) throws {
		let source = SegmentedValues(values: Array(0..<count))
		var target = RigidDeque<Int>(capacity: count + 3)
		target.append(copying: [100, 101, 102])
		#expect(target.popFirst() == 100)
		#expect(target.popFirst() == 101)
		let inserted = target.prepend(copying: source)
		#expect(inserted == 0..<count)
		try #require(target.count == count + 1)
		for index in 0..<count { #expect(target[index] == index) }
		#expect(target[count] == 102)
		#expect(source.values == Array(0..<count))
	}

	@available(anyAppleOS 27, *)
	@Test("UniqueDeque copies every span across growth and wrapping", arguments: [0, 1, 3, 7])
	func unique(count: Int) throws {
		let source = SegmentedValues(values: Array(0..<count))
		var target = UniqueDeque<Int>(minimumCapacity: 3)
		target.append(copying: [100, 101, 102])
		#expect(target.popFirst() == 100)
		#expect(target.popFirst() == 101)
		let inserted = target.prepend(copying: source)
		#expect(inserted == 0..<count)
		try #require(target.count == count + 1)
		for index in 0..<count { #expect(target[index] == index) }
		#expect(target[count] == 102)
		#expect(source.values == Array(0..<count))
	}
}
