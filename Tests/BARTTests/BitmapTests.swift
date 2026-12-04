// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bart/src/{allot,lpm,lib}.rs.

import BART
import Bits
import Testing

@Suite("ts_bart::allot::test")
struct AllotTests {
	@Test("compare_bart")
	func compareBART() {
		let cases: [(UInt8, Bitset256, Bitset256)] = [
			(1, Bitset256(words: [UInt64.max - 1, .max, .max, .max]), .full),
			(
				26, Bitset256(words: [0x30_0000_0400_0000, 0xf00_0000_0000, 0, 0xff0000]),
				Bitset256(words: [0, 0, 0xffff_0000_0000, 0])
			),
			(255, Bitset256(bits: [255].span), Bitset256(bits: [254, 255].span)),
		]
		for (index, prefixes, fringe) in cases {
			#expect(BaseIndex(index).coveredPrefixes == prefixes)
			#expect(BaseIndex(index).coveredFringe == fringe)
		}
	}
}

@Suite("ts_bart")
struct BitmapDocumentationTests {
	@Test("lpm::lookup")
	func lookup() {
		let prefixes = Bitset256(bits: [1].span)
		#expect(prefixes.intersects(BaseIndex(prefix7: 1).matchingPrefixes))
	}

	@Test("allot::prefix")
	func coveredPrefixes() {
		let prefixes = BaseIndex(octet: 0, prefixLength: 0).coveredPrefixes
		let testIndex = BaseIndex(octet: 0, prefixLength: 5)
		#expect(prefixes.intersects(Bitset256(bits: [Int(testIndex.rawValue)].span)))
	}
}

@Suite("ts_bart::test")
struct LookupTableTests {
	@Test("lut_size")
	func lookupTableSize() {
		#expect(bartLookupTableBytes == 32 * 1024)
	}
}
