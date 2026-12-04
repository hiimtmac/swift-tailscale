// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral checks for Array256 performance changes.

import Testing

@testable import Bits

@Suite("Bits::Array256 performance parity")
struct Array256PerformanceTests {
	@Test("copying_lookup_matches_borrowed_lookup_for_optional_reference_values")
	func copyingLookup() {
		var array = Array256<Payload?>()
		for index in UInt8.min...UInt8.max where index % 3 == 0 {
			array.insert(index, index % 2 == 0 ? Payload(Int(index)) : nil)
		}
		for index in UInt8.min...UInt8.max {
			let copied = array.get(index)
			let borrowed = array.withValue(at: index) { $0 }
			#expect((copied == nil) == (borrowed == nil))
			if let copied, let borrowed { #expect(copied === borrowed) }
		}
		let held = array.get(0)!
		array.clear()
		#expect(held?.value == 0)
		#expect(array.get(0) == nil)
	}

	@Test("read_only_iteration_preserves_typed_early_exit", arguments: [false, true])
	func earlyExit(suffix: Bool) {
		let array = Array256<Int>([(0, 10), (63, 20), (64, 30), (255, 40)])
		var visited: [UInt8] = []
		let visit = { (index: UInt8, value: borrowing Int) throws(Stop) in
			visited.append(index)
			if index == 64 { throw .now }
			#expect(value == (index == 0 ? 10 : 20))
		}
		do {
			if suffix {
				try array.forEachEntry(after: 0, visit)
			} else {
				try array.forEachEntry(visit)
			}
			Issue.record("iteration should throw")
		} catch {
			#expect(error == .now)
		}
		#expect(visited == (suffix ? [63, 64] : [0, 63, 64]))
		#expect(array.get(255) == 40)
	}
}

private enum Stop: Error { case now }

private final class Payload {
	let value: Int

	init(_ value: Int) {
		self.value = value
	}
}
