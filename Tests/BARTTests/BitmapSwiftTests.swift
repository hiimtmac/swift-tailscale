// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Testing

@Suite("BART bitmap invariants")
struct BitmapSwiftTests {
	@Test("every octet and prefix length round-trips with host bits cleared")
	func mapping() {
		#expect(BaseIndex(rawValue: 0) == nil)
		for value in 1...255 {
			let index = BaseIndex(UInt8(value))
			#expect(BaseIndex(rawValue: UInt8(value)) == index)
			let prefix = index.prefix
			#expect(BaseIndex(octet: prefix.octet, prefixLength: prefix.length) == index)
			#expect(index.parent?.rawValue == (value == 1 ? nil : UInt8(value / 2)))
			if let children = index.children {
				#expect(children.lower.parent == index)
				#expect(children.upper.parent == index)
			} else {
				#expect(prefix.length == 7)
			}
			for depth in 0..<16 {
				#expect(index.prefixBits(depth: depth) == UInt8(depth * 8) + prefix.length)
			}
		}
		for octet in UInt8.min...UInt8.max {
			for length in UInt8(0)...7 {
				let index = BaseIndex(octet: octet, prefixLength: length)
				let blockSize = 1 << (8 - Int(length))
				#expect(index.prefix.octet == UInt8(Int(octet) / blockSize * blockSize))
				#expect(index.prefix.length == length)
				#expect(index.range.contains(octet))
				#expect(Int(index.range.upperBound) - Int(index.range.lowerBound) + 1 == blockSize)
			}
			#expect(BaseIndex(prefix7: octet) == BaseIndex(octet: octet, prefixLength: 7))
		}
	}

	@Test("all lookup-table bits agree with independent prefix containment")
	func masks() {
		for raw in 1...255 {
			let index = BaseIndex(UInt8(raw))
			let prefix = index.prefix
			let ancestors = index.matchingPrefixes
			let descendants = index.coveredPrefixes
			let fringe = index.coveredFringe
			#expect(!ancestors.test(0))
			#expect(!descendants.test(0))
			#expect(ancestors.countOnes == Int(prefix.length) + 1)
			#expect(fringe.countOnes == 1 << (8 - Int(prefix.length)))
			for candidate in 1...255 {
				let other = BaseIndex(UInt8(candidate)).prefix
				let otherBlock = 1 << (8 - Int(other.length))
				let block = 1 << (8 - Int(prefix.length))
				let isAncestor =
					other.length <= prefix.length
					&& Int(prefix.octet) / otherBlock == Int(other.octet) / otherBlock
				let isDescendant =
					other.length >= prefix.length
					&& Int(other.octet) / block == Int(prefix.octet) / block
				#expect(ancestors.test(candidate) == isAncestor)
				#expect(descendants.test(candidate) == isDescendant)
			}
			for octet in 0...255 {
				let block = 1 << (8 - Int(prefix.length))
				#expect(fringe.test(octet) == (octet / block == Int(prefix.octet) / block))
			}
		}
	}

	@Test("rank maps occupied indices to compact values across every word boundary")
	func packedPositions() {
		var prefixes = Array256<Int>()
		var children = Array256<Int>()
		// Multiplication by 73 permutes the entire byte domain.
		for step in 0...255 {
			let octet = UInt8(truncatingIfNeeded: step * 73)
			children.insert(octet, Int(octet) * 17)
			if let index = BaseIndex(rawValue: octet) {
				prefixes.insert(index.rawValue, Int(octet) * 19)
			}
			var prefixRank = 0
			var childRank = 0
			for raw in 0...255 {
				if prefixes.test(UInt8(raw)) {
					prefixRank += 1
					#expect(prefixes.get(UInt8(raw)) == raw * 19)
				}
				if children.test(UInt8(raw)) {
					childRank += 1
					#expect(children.get(UInt8(raw)) == raw * 17)
				}
				#expect(prefixes.bitset.rank256(raw) == prefixRank)
				#expect(children.bitset.rank256(raw) == childRank)
			}
			let hasPrefixZero = prefixes.test(0)
			let hasChildZero = children.test(0)
			#expect(!hasPrefixZero)
			#expect(hasChildZero)
		}
		#expect(prefixes.count == 255)
		#expect(children.count == 256)
		for raw in (0...255).reversed() {
			#expect(children.remove(UInt8(raw)) == raw * 17)
			if raw != 0 { #expect(prefixes.remove(UInt8(raw)) == raw * 19) }
		}
		#expect(prefixes.isEmpty && children.isEmpty)
	}

	@Test("longest match agrees with scanning all eligible prefix lengths")
	func longestMatch() {
		for pattern in 0..<16 {
			var occupied = Bitset256.empty
			for raw in 1...255 where (raw * 37 + pattern * 11) % 17 < pattern {
				occupied.set(raw)
			}
			for raw in 1...255 {
				let index = BaseIndex(UInt8(raw))
				var expected: Int?
				for length in UInt8(0)...index.prefix.length {
					let candidate = BaseIndex(octet: index.prefix.octet, prefixLength: length)
					if occupied.test(Int(candidate.rawValue)) { expected = Int(candidate.rawValue) }
				}
				let actual = occupied.intersectionTop(index.matchingPrefixes)
				#expect(actual == expected)
				if let actual {
					var position = 0
					for candidate in 1..<actual where occupied.test(candidate) { position += 1 }
					#expect(occupied.rank256(actual) - 1 == position)
				}
			}
		}
	}

	@Test("numeric ordering, prefix ordering and diagnostics")
	func ordering() {
		#expect(BaseIndex(3) < BaseIndex(4))
		#expect(BaseIndex(4).precedesInPrefixOrder(BaseIndex(3)))
		#expect(BaseIndex(2).precedesInPrefixOrder(BaseIndex(4)))
		#expect(!BaseIndex(2).precedesInPrefixOrder(BaseIndex(2)))
		#expect(BaseIndex(21).description == "21")
		#expect(BaseIndex(21).prefixDescription == "80/4")
		#expect(BaseIndex(21).debugDescription == "BaseIndex(21 => 80/4)")
		#expect(MemoryLayout<BaseIndex>.size == 1)
		#expect(MemoryLayout<Bitset256>.size == 32)
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("invalid programmer inputs trap", .disabled("Exit tests are unavailable on this platform"))
		func invalidInputs() {}
	#else
		@Test("invalid programmer inputs trap")
		func invalidInputs() async {
			await #expect(processExitsWith: .failure) { _ = BaseIndex(0) }
			await #expect(processExitsWith: .failure) { _ = BaseIndex(octet: 0, prefixLength: 8) }
		}
	#endif
}
