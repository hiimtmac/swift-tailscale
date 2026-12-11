// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_bart/src/base_index.rs.

import BART
import Testing

@Suite("ts_bart::base_index::test")
struct BaseIndexTests {
	@Test("test_octet_to_idx")
	func octetToIndex() {
		#expect(BaseIndex(prefix7: 0).rawValue == 128)
		#expect(BaseIndex(prefix7: 255).rawValue == 255)
		#expect(BaseIndex(prefix7: 128).rawValue == 192)
	}

	@Test("test_pfx_bits")
	func prefixBits() {
		#expect(BaseIndex(1).prefixBits(depth: 0) == 0)
		#expect(BaseIndex(19).prefixBits(depth: 0) == 4)
		#expect(BaseIndex(19).prefixBits(depth: 15) == 124)
	}

	@Test("test_pfx_to_idx")
	func prefixToIndex() {
		for (octet, length, expected): (UInt8, UInt8, UInt8) in [
			(0, 0, 1), (0, 1, 2), (128, 1, 3), (80, 4, 21), (255, 7, 255),
		] {
			#expect(BaseIndex(octet: octet, prefixLength: length).rawValue == expected)
		}
	}

	@Test("test_idx_to_pfx")
	func indexToPrefix() {
		for (index, octet, length): (UInt8, UInt8, UInt8) in [
			(1, 0, 0), (15, 224, 3), (255, 254, 7), (2, 0, 1), (3, 128, 1),
			(4, 0, 2), (5, 64, 2), (6, 128, 2), (7, 192, 2), (15, 224, 3),
			(31, 240, 4), (63, 248, 5), (127, 252, 6), (255, 254, 7),
		] {
			#expect(BaseIndex(index).prefix.octet == octet)
			#expect(BaseIndex(index).prefix.length == length)
		}
	}

	@Test("test_idx_to_range")
	func indexToRange() {
		for (index, first, last): (UInt8, UInt8, UInt8) in [
			(1, 0, 255), (2, 0, 127), (3, 128, 255), (4, 0, 63), (8, 0, 31),
			(13, 160, 191), (81, 68, 71), (254, 252, 253), (255, 254, 255),
		] {
			#expect(BaseIndex(index).range == first...last)
		}
	}

	@Test("test_net_mask")
	func networkMask() {
		let expected: [UInt8] = [0, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff]
		for bits in 0...8 { #expect(BaseIndex.netMask(UInt8(bits)) == expected[bits]) }
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test("test_net_mask_panics", .disabled("Exit tests are unavailable on this platform"))
		func invalidNetworkMask() {}
	#else
		@Test("test_net_mask_panics")
		func invalidNetworkMask() async {
			await #expect(processExitsWith: .failure) { _ = BaseIndex.netMask(9) }
		}
	#endif

	@Test("roundtrip_pfx_7")
	func roundtripPrefix7() {
		#expect(BaseIndex(prefix7: 131).prefix.length == 7)
	}
}

@Suite("ts_bart::base_index::BaseIndex")
struct BaseIndexDocumentationTests {
	@Test("parent")
	func parent() {
		#expect(BaseIndex(octet: 0, prefixLength: 4).parent == BaseIndex(octet: 0, prefixLength: 3))
	}

	@Test("children")
	func children() {
		let children = BaseIndex(octet: 0, prefixLength: 0).children
		#expect(children?.lower == BaseIndex(octet: 0, prefixLength: 1))
		#expect(children?.upper == BaseIndex(octet: 128, prefixLength: 1))
	}
}
