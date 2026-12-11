// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BasicContainers
import BitCollections
import Synchronization
import Testing

private final class Destructions: Sendable {
	let values = Mutex<[Int]>([])
}

private struct TrackedElement: ~Copyable {
	let id: Int
	let destructions: Destructions

	init(
		id: Int,
		destructions: Destructions
	) {
		self.id = id
		self.destructions = destructions
	}

	deinit {
		destructions.values.withLock { $0.append(id) }
	}
}

@Suite("Collections 1.7.4 project integration regressions")
struct CollectionsRegressionTests {
	@Test("RigidArray move preserves every element and destroys each exactly once")
	func movingRigidArray() {
		let destructions = Destructions()
		do {
			var source = RigidArray<TrackedElement>(capacity: 3)
			for id in 1...3 { source.append(TrackedElement(id: id, destructions: destructions)) }
			var target = UniqueArray<TrackedElement>()
			target.append(TrackedElement(id: 0, destructions: destructions))
			let inserted = target.append(moving: &source)
			#expect(inserted == 1..<4)
			#expect(source.count == 0)
			#expect(source.capacity == 3)
			#expect(target.count == 4)
			for index in 0..<target.count { #expect(target[index].id == index) }
			#expect(destructions.values.withLock { $0.isEmpty })
		}
		#expect(destructions.values.withLock { $0.sorted() } == [0, 1, 2, 3])
	}

	@Test("OutputSpan move used by packet construction remains a separate overload")
	func movingEditedSpan() {
		var source = RigidArray<Int>(capacity: 3)
		for value in 1...3 { source.append(value) }
		var target = UniqueArray<Int>()
		let inserted = source.edit { span in target.append(moving: &span) }
		#expect(inserted == 0..<3)
		#expect(source.count == 0)
		#expect(target.count == 3)
		for index in 0..<target.count { #expect(target[index] == index + 1) }
	}

	@Test("Replacement range reports initialized elements rather than requested capacity")
	func partiallyInitializedReplacement() {
		var array = RigidArray<Int>(capacity: 8)
		for value in [10, 20, 30] { array.append(value) }
		let inserted = array.replaceSubrange(1..<2, addingCount: 4) { span in
			span.append(40)
			span.append(50)
		}
		#expect(inserted == 1..<3)
		#expect(array.count == 4)
		for (index, expected) in [10, 40, 50, 30].enumerated() { #expect(array[index] == expected) }
	}

	@Test("Bounded mutable spans advance their cursor in both directions")
	func spanNavigation() {
		var array = RigidArray<Int>(capacity: 6)
		for value in 0..<6 { array.append(value) }
		var index = 1
		do {
			var span = array.nextMutableSpan(after: &index, maxCount: 2, limitedBy: 5)
			#expect(span.count == 2)
			span[0] = 10
		}
		#expect(index == 3)
		#expect(array[1] == 10)
		do {
			let span = array.previousSpan(before: &index, maxCount: 2)
			#expect(span.count == 2)
			#expect(span[0] == 10 && span[1] == 2)
		}
		#expect(index == 1)
	}

	@Test("Resizing bit shifts discard exactly the requested suffix", arguments: [1, 3, 63, 64, 65])
	func resizingBitShift(amount: Int) {
		let values = (0..<130).map { $0 % 3 == 0 }
		var bits = BitArray(values)
		bits.resizingShiftRight(by: amount)
		#expect(Array(bits) == Array(values.dropFirst(amount)))
	}
}
