// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral checks for the ts_array256 port.

import Synchronization
import Testing

@testable import Bits

@Suite("Bits::Array256")
struct Array256SwiftTests {
	@Test("ordered_iteration_and_exclusive_suffix", arguments: UInt8.min...UInt8.max)
	func iteration(after: UInt8) {
		let input: [(UInt8, Int)] = [(255, 9), (64, 3), (0, 1), (127, 5), (63, 2), (128, 6)]
		let array = Array256<Int>(input)
		var indices: [UInt8] = []
		var values: [Int] = []
		array.forEachEntry { index, value in
			indices.append(index)
			values.append(value)
		}
		#expect(indices == [0, 63, 64, 127, 128, 255])
		#expect(values == [1, 2, 3, 5, 6, 9])
		var suffix: [UInt8] = []
		array.forEachEntry(after: after) { index, value in
			suffix.append(index)
			#expect(value == input.first { $0.0 == index }!.1)
		}
		#expect(suffix == indices.filter { $0 > after })
	}

	@Test("borrowed_slot_preserves_sparse_indices_and_ownership")
	func borrowedSlot() {
		let drops = DropLog()
		do {
			var array = Array256<TrackedValue>()
			for index: UInt8 in [255, 64, 0, 128, 63] {
				array.insert(index, TrackedValue(id: Int(index), drops: drops))
			}
			for index in UInt8.min...UInt8.max {
				let slot = array.slot(at: index)
				if !slot.isEmpty {
					#expect(slot.count == 1)
					#expect(slot[0].id == Int(index))
				} else {
					#expect([255, 64, 0, 128, 63].contains(index) == false)
				}
			}
			#expect(drops.values.withLock { $0.isEmpty })
			array.clear()
		}
		#expect(drops.values.withLock { $0.sorted() } == [0, 63, 64, 128, 255])
		var optional = Array256<Int?>()
		optional.insert(7, nil)
		let slot = optional.slot(at: 7)
		#expect(slot.count == 1)
		#expect(slot[0] == nil)
	}

	@Test("mutable_slot_preserves_sparse_indices_and_noncopyable_owners")
	func mutableSlot() {
		let drops = DropLog()
		do {
			var array = Array256<TrackedValue>()
			let indices: [UInt8] = [0, 63, 64, 127, 128, 255]
			for index in indices.reversed() {
				array.insert(index, TrackedValue(id: Int(index), drops: drops))
			}
			for index in UInt8.min...UInt8.max {
				var slot = array.mutableSlot(at: index)
				#expect(slot.count == (indices.contains(index) ? 1 : 0))
				if !slot.isEmpty { slot[0].payload = Int(index) + 1 }
			}
			#expect(array.count == indices.count)
			array.forEachEntry { index, value in
				#expect(value.id == Int(index))
				#expect(value.payload == Int(index) + 1)
			}
			#expect(drops.values.withLock { $0.isEmpty })
			array.clear()
		}
		#expect(drops.values.withLock { $0.sorted() } == [0, 63, 64, 127, 128, 255])
		var optional = Array256<Int?>()
		optional.insert(7, nil)
		do {
			var slot = optional.mutableSlot(at: 7)
			#expect(slot.count == 1)
			#expect(slot[0] == nil)
			slot[0] = 42
		}
		#expect(optional.get(7)! == 42)
	}

	@Test("replacement_cloning_formatting_and_clear")
	func cloningAndClear() {
		let original = Array256<Int>([(255, 1), (0, 2), (255, 3)])
		#expect(original.count == 2)
		#expect(original.debugDescription == "{0: 2, 255: 3}")
		var clone = original.clone()
		#expect((clone == original) == true)
		var firstHash = Hasher()
		var secondHash = Hasher()
		original.hash(into: &firstHash)
		clone.hash(into: &secondHash)
		#expect(firstHash.finalize() == secondHash.finalize())
		clone[255] += 4
		#expect(clone[255] == 7)
		#expect(original[255] == 3)
		#expect((clone == original) == false)
		let transformed = original.clone(with: { $0 * 2 })
		#expect(transformed.debugDescription == "{0: 4, 255: 6}")
		clone.clear()
		#expect(clone.count == 0)
		#expect(clone.bitset.isEmpty == true)
		#expect(clone.debugDescription == "{}")
		let emptyClone = clone.clone()
		#expect((emptyClone == clone) == true)
		#expect(emptyClone.count == 0)
		var visits = 0
		clone.forEachEntry { _, _ in visits += 1 }
		clone.forEachEntry(after: 0) { _, _ in visits += 1 }
		#expect(visits == 0)
		clone.insert(128, 8)
		#expect(clone.get(128) == 8)
		#expect(clone.get(255) == nil)
	}

	@Test("intersection_and_missing_access")
	func intersections() {
		var array = Array256<Int>([(0, 1), (64, 2), (255, 3)])
		#expect(array.intersects(.empty) == false)
		#expect(array.intersectionTop(.empty) == nil)
		#expect(array.intersectionTop(.full) == 255)
		let mask = Bitset256(words: [0, 1, 0, 0])
		#expect(array.intersects(mask) == true)
		#expect(array.intersectionTop(mask) == 64)
		let absent = array.withValue(at: 1) { _ in Issue.record("absent read") }
		let absentMutable = array.withMutableValue(at: 1) { _ in Issue.record("absent mutation") }
		#expect(absent == nil)
		#expect(absentMutable == nil)
		array.forEachMutableEntry { index, value in value += Int(index) }
		#expect(array.get(64) == 66)
		#expect(array.get(255) == 258)
		#expect(array.bitset.countOnes == 3)
	}

	@Test("optional_payload_is_distinct_from_absence")
	func optionalPayload() {
		var array = Array256<Int?>()
		let old = array.insert(10, nil)
		#expect(old == nil)
		#expect(array.test(10) == true)
		let value = array.get(10)
		#expect(value != nil)
		#expect(value! == nil)
		let removed = array.remove(10)
		#expect(removed != nil)
		#expect(removed! == nil)
		#expect(array.test(10) == false)
	}

	@Test("noncopyable_ownership_and_destruction")
	func ownership() {
		let drops = DropLog()
		do {
			var array = Array256<TrackedValue>()
			array.insert(200, TrackedValue(id: 1, drops: drops))
			array.insert(0, TrackedValue(id: 2, drops: drops))
			array.insert(64, TrackedValue(id: 3, drops: drops))
			let old = array.insert(64, TrackedValue(id: 4, drops: drops))
			if let value = consume old {
				#expect(value.id == 3)
			} else {
				Issue.record("replacement must return ownership")
			}
			array.withMutableValue(at: 200) { $0.payload = 90 }
			let read = array.withValue(at: 200) { $0.payload }
			#expect(read == 90)
			array.forEachMutableEntry { index, value in value.payload += Int(index) }
			var seen: [Int] = []
			array.forEachEntry { _, value in seen.append(value.id) }
			#expect(seen == [2, 4, 1])
			let clone = array.clone { TrackedValue(id: $0.id + 10, drops: drops) }
			#expect(clone.debugDescription { String($0.id) } == "{0: 12, 64: 14, 200: 11}")
			let removed = array.remove(0)
			if let value = consume removed {
				#expect(value.id == 2)
			} else {
				Issue.record("removal must return ownership")
			}
			array.clear()
			#expect(array.count == 0)
		}
		#expect(drops.values.withLock { $0.sorted() } == [1, 2, 3, 4, 11, 12, 14])
	}

	@Test("typed_throw_ends_borrow_and_cleans_partial_clone")
	func throwing() {
		let drops = DropLog()
		var array = Array256<TrackedValue>()
		array.insert(0, TrackedValue(id: 0, drops: drops))
		array.insert(1, TrackedValue(id: 1, drops: drops))
		do {
			_ = try array.clone { (value: borrowing TrackedValue) throws(Stop) -> TrackedValue in
				if value.id == 1 { throw .now }
				return TrackedValue(id: 10, drops: drops)
			}
			Issue.record("clone should throw")
		} catch {
			#expect(error == .now)
		}
		#expect(drops.values.withLock { $0 } == [10])
		do {
			try array.forEachMutableEntry { (index: UInt8, value: inout TrackedValue) throws(Stop) in
				value.payload += 1
				if index == 0 { throw .now }
			}
			Issue.record("iteration should throw")
		} catch {
			#expect(error == .now)
		}
		#expect(array.withValue(at: 0) { $0.payload } == 1)
		#expect(array.withValue(at: 1) { $0.payload } == 0)
		array.insert(255, TrackedValue(id: 255, drops: drops))
		#expect(array.count == 3)
	}

	@Test("mutation_matches_dictionary_model")
	func model() {
		var array = Array256<Int>()
		var model: [UInt8: Int] = [:]
		var random: UInt64 = 0xA256_B17
		for step in 0..<3000 {
			random = random &* 6_364_136_223_846_793_005 &+ 1
			let index = UInt8(truncatingIfNeeded: random >> 32)
			if step % 503 == 0 {
				array.clear()
				model.removeAll()
			} else if step % 3 == 0 {
				let removed = array.remove(index)
				#expect(removed == model.removeValue(forKey: index))
			} else {
				let old = array.insert(index, step)
				#expect(old == model.updateValue(step, forKey: index))
			}
			#expect(array.count == model.count)
			#expect(array.bitset.countOnes == model.count)
			#expect(array.get(index) == model[index])
			var indices: [UInt8] = []
			array.forEachEntry { key, value in
				indices.append(key)
				#expect(model[key] == value)
			}
			#expect(indices == model.keys.sorted())
		}
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("missing_subscript_traps", .disabled("Exit tests are unavailable on this platform"))
		func missingSubscript() {}
	#else
		@Test("missing_subscript_traps")
		func missingSubscript() async {
			await #expect(processExitsWith: .failure) {
				let array = Array256<Int>()
				_ = array[0]
			}
			await #expect(processExitsWith: .failure) {
				var array = Array256<Int>()
				array[255] = 1
			}
		}
	#endif
}

private enum Stop: Error { case now }

private struct TrackedValue: ~Copyable {
	let id: Int
	var payload = 0
	let drops: DropLog

	deinit {
		drops.values.withLock { $0.append(id) }
	}
}

// Shared observation is intentional: every independently owned value reports to
// the same test log. The mutex keeps sanitizer runs race-free.
private final class DropLog: Sendable {
	let values = Mutex<[Int]>([])
}
