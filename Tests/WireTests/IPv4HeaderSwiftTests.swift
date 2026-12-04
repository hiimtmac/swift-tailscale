// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("IPv4 header view")
struct IPv4HeaderSwiftTests {
	@Test("Validation order and every version/IHL combination")
	func validationOrder() throws {
		for first in UInt8.min...UInt8.max {
			for count in 0...61 {
				var bytes = Array(repeating: UInt8(0), count: count)
				if count > 0 { bytes[0] = first }
				let version = first >> 4
				let ihl = first & 15
				if count < 20 {
					expectIPv4Error(bytes.span, .truncated(required: 20, actual: count))
				} else if version != 4 {
					expectIPv4Error(bytes.span, .unexpectedVersion(version))
				} else if ihl < 5 {
					expectIPv4Error(bytes.span, .invalidHeaderLength(ihl))
				} else if count < Int(ihl) * 4 {
					expectIPv4Error(bytes.span, .truncated(required: Int(ihl) * 4, actual: count))
				} else {
					let view = try IPv4HeaderView(bytes.span)
					#expect(view.headerLength == Int(ihl) * 4)
				}
			}
		}
	}

	@Test("Unaligned borrowed bytes and options retain their original storage")
	func borrowedSlices() throws {
		for sample in ipv4HeaderCases {
			let input = [UInt8(0xff)] + sample.bytes + [0xfe]
			let bytes = input.span.extracting(1..<(input.count - 1))
			let view = try IPv4HeaderView(bytes)
			let sameHeaderStorage = view.bytes.isIdentical(to: bytes)
			#expect(sameHeaderStorage)
			let sameOptionsStorage = view.options.isIdentical(to: bytes.extracting(20...))
			#expect(sameOptionsStorage)
			#expect(view.totalLength == sample.totalLength)
			#expect(view.identification == sample.identification)
			#expect(view.headerChecksum == sample.checksum)
		}
	}

	@Test("Header-only parsing preserves length claims and ignores checksum/options content")
	func headerOnly() throws {
		var bytes = InlineArray<60, UInt8>(repeating: 0xff)
		bytes[0] = 0x4f
		let view = try IPv4HeaderView(bytes.span)
		#expect(view.totalLength == 65_535)
		#expect(try view.payloadLength() == 65_475)
		#expect(view.headerChecksum == 65_535)
		#expect(view.options.count == 40)
		#expect(view.fragmentOffset == 8191)
		#expect(view.dontFragment == true)
		#expect(view.moreFragments == true)
		#expect(view.isFragmentingPayload == true)
	}

	@Test("etherparse::Ipv4HeaderSlice::payload_len documentation")
	func payloadLengthExample() throws {
		var bytes = InlineArray<20, UInt8>(repeating: 0)
		bytes[0] = 0x45
		bytes[3] = 120
		do {
			let good = try IPv4HeaderView(bytes.span)
			let payloadLength = try good.payloadLength()
			#expect(payloadLength == 100)
		}
		bytes[3] = 19
		let bad = try IPv4HeaderView(bytes.span)
		do {
			_ = try bad.payloadLength()
			Issue.record("Accepted undersized length claim")
		} catch {
			#expect(error == .totalLengthTooSmall(required: 20, actual: 19))
		}
	}

	@Test("All fragmentation bits, including the reserved flag")
	func allFragmentationBits() throws {
		var bytes = InlineArray<20, UInt8>(repeating: 0)
		bytes[0] = 0x45
		for flags in UInt16.min...UInt16.max {
			bytes[6] = UInt8(flags >> 8)
			bytes[7] = UInt8(truncatingIfNeeded: flags)
			let view = try IPv4HeaderView(bytes.span)
			#expect(view.fragmentOffset == flags & 0x1fff)
			#expect(view.dontFragment == (flags & 0x4000 != 0))
			#expect(view.moreFragments == (flags & 0x2000 != 0))
			#expect(view.isFragmentingPayload == (flags & 0x3fff != 0))
		}
	}
}
