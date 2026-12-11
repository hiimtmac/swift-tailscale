// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing

@Suite("Apple 26 compatibility")
struct CompatibilityTests {
	@Test("each platform compiles the expected backend")
	func backendSelection() {
		// The test target receives the same Apple-only define as the module.
		#if APPLE_26_SUBSTITUTES
			#expect(CompatibilityBackend.current == .substitutes)
			#expect(String(reflecting: UniqueArray<Int>.self).hasPrefix("Compatibility."))
			#expect(String(reflecting: UniqueBox<Int>.self).hasPrefix("Compatibility."))
			#expect(String(reflecting: MutableRef<Int>.self).hasPrefix("Compatibility."))
		#else
			#expect(CompatibilityBackend.current == .native)
			#expect(String(reflecting: UniqueArray<Int>.self).hasPrefix("Swift."))
			#expect(String(reflecting: UniqueBox<Int>.self).hasPrefix("Swift."))
			#expect(String(reflecting: MutableRef<Int>.self).hasPrefix("Swift."))
		#endif
	}

	@Test("owning array insertion, mutation, removal and spans")
	func uniqueArray() {
		var values = UniqueArray<Payload>(minimumCapacity: 2)
		values.append(Payload(number: 10))
		values.append(Payload(number: 30))
		values.insert(Payload(number: 20), at: 1)
		values[2].number += 1
		let count = values.count
		#expect(count == 3)
		let first = values.span[0].number
		#expect(first == 10)
		let second = values.span[1].number
		#expect(second == 20)
		let third = values.span[2].number
		#expect(third == 31)
		let removedFirst = values.remove(at: 0).number
		#expect(removedFirst == 10)
		let removedLast = values.removeLast().number
		#expect(removedLast == 31)
		let remaining = values.count
		#expect(remaining == 1)
		values.removeAll()
		let isEmpty = values.isEmpty
		#expect(isEmpty)
	}

	@Test("a uniquely owned box borrows, mutates and releases its value")
	func uniqueBox() {
		var box = UniqueBox(Payload(number: 1))
		box.value.number = 2
		let mutated = box.value.number
		#expect(mutated == 2)
		let released = box.consume().number
		#expect(released == 2)
	}

	@Test("a mutable reference changes the original owner")
	func mutableReference() {
		var value = Payload(number: 7)
		var reference = MutableRef(&value)
		reference.value.number += 1
		let incremented = value.number
		#expect(incremented == 8)
	}

	@Test("a mutable reference changes an element in its owner's storage in place")
	func elementReference() {
		var values = UniqueArray<Payload>()
		values.append(Payload(number: 3))
		values.append(Payload(number: 5))
		var reference = MutableRef(&values[1])
		reference.value.number = 6
		let first = values.span[0].number
		#expect(first == 3)
		let second = values.span[1].number
		#expect(second == 6)
	}

	@Test("a reborrowed mutable reference writes through to the original owner")
	func reborrowedReference() {
		var value = Pair(left: Payload(number: 1), right: Payload(number: 2))
		var outer = MutableRef(&value)
		var inner = MutableRef(&outer.value.right)
		inner.value.number = 20
		let left = value.left.number
		#expect(left == 1)
		let right = value.right.number
		#expect(right == 20)
	}

	@Test("span iteration yields bounded borrowed chunks")
	func spanIteration() {
		let values: InlineArray<4, Int> = [10, 20, 30, 40]
		let span = values.span
		var iterator = span.makeBorrowingIterator()
		let none = iterator.nextSpan(maxCount: 0).count
		#expect(none == 0)
		let (firstCount, third) = {
			let first = iterator.nextSpan(maxCount: 3)
			return (first.count, first[2])
		}()
		#expect(firstCount == 3)
		#expect(third == 30)
		let last = iterator.nextSpan(maxCount: .max)[0]
		#expect(last == 40)
		let exhausted = iterator.nextSpan(maxCount: .max).count
		#expect(exhausted == 0)
		#expect(sum(span) == 100)
	}
}

/// Generic over the selected protocol, as consumers are.
private func sum<Elements: Iterable<Int, Never> & ~Escapable>(_ elements: Elements) -> Int {
	var total = 0
	var iterator = elements.makeBorrowingIterator()
	while true {
		let chunk = iterator.nextSpan(maxCount: .max)
		if chunk.isEmpty { return total }
		for index in chunk.indices { total += chunk[index] }
	}
}

private struct Payload: ~Copyable {
	var number: Int
}

private struct Pair: ~Copyable {
	var left: Payload
	var right: Payload
}
