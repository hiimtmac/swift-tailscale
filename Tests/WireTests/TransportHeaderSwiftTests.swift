// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("UDP and TCP header views")
struct TransportHeaderSwiftTests {
	@Test("Every TCP offset/reserved/NS byte at every boundary length")
	func validationOrder() throws {
		for field in UInt8.min...UInt8.max {
			for count in 0...61 {
				var bytes = Array(repeating: UInt8(0xff), count: count)
				if count > 12 { bytes[12] = field }
				let offset = field >> 4
				if count < 20 {
					expectTCPError(bytes.span, .truncated(required: 20, actual: count))
				} else if offset < 5 {
					expectTCPError(bytes.span, .dataOffsetTooSmall(offset))
				} else if count < Int(offset) * 4 {
					expectTCPError(bytes.span, .truncated(required: Int(offset) * 4, actual: count))
				} else {
					let view = try TCPHeaderView(bytes.span)
					#expect(view.headerLength == Int(offset) * 4)
					#expect(view.ns == (field & 1 != 0))
					#expect(view.options.count == Int(offset) * 4 - 20)
				}
			}
		}
	}

	@Test("UDP header accepts every length claim without requiring the payload")
	func udpLengthClaims() throws {
		var bytes = InlineArray<8, UInt8>(repeating: 0xff)
		for length in UInt16.min...UInt16.max {
			bytes[4] = UInt8(length >> 8)
			bytes[5] = UInt8(truncatingIfNeeded: length)
			let view = try UDPHeaderView(bytes.span)
			#expect(view.length == length)
			#expect(view.headerLength == 8)
			#expect(view.checksum == .max)
		}
	}

	@Test("Unaligned UDP header borrows exactly eight bytes")
	func udpBorrowedBytes() throws {
		for sample in udpHeaderCases {
			let storage = [UInt8(0xff)] + sample.bytes + [0xfe]
			let input = storage.span.extracting(1...)
			let view = try UDPHeaderView(input)
			let sameStorage = view.bytes.isIdentical(to: input.extracting(..<8))
			#expect(sameStorage)
			#expect(view.sourcePort == sample.sourcePort)
			#expect(view.destinationPort == sample.destinationPort)
			#expect(view.length == sample.length)
			#expect(view.checksum == sample.checksum)
		}
	}

	@Test("Unaligned TCP fields and options borrow only the declared header")
	func tcpBorrowedBytes() throws {
		for sample in tcpHeaderCases {
			let storage = [UInt8(0xff)] + sample.bytes + [0xfe]
			let input = storage.span.extracting(1...)
			let view = try TCPHeaderView(input)
			let sameStorage = view.bytes.isIdentical(to: input.extracting(..<sample.bytes.count))
			#expect(sameStorage)
			let sameOptions = view.options.isIdentical(to: input.extracting(20..<sample.bytes.count))
			#expect(sameOptions)
			#expect(view.sourcePort == sample.sourcePort)
			#expect(view.destinationPort == sample.destinationPort)
			#expect(view.sequenceNumber == sample.sequenceNumber)
			#expect(view.acknowledgmentNumber == sample.acknowledgmentNumber)
			#expect(view.windowSize == sample.windowSize)
			#expect(view.checksum == sample.checksum)
			#expect(view.urgentPointer == sample.urgentPointer)
		}
	}

	@Test("TCP accepts reserved bits, conflicting flags, arbitrary options and checksum")
	func headerOnly() throws {
		let bytes = InlineArray<60, UInt8>(repeating: 0xff)
		let view = try TCPHeaderView(bytes.span)
		#expect(view.dataOffset == 15)
		#expect(view.sequenceNumber == .max)
		#expect(view.acknowledgmentNumber == .max)
		#expect(view.ns && view.fin && view.syn && view.rst && view.psh)
		#expect(view.ack && view.urg && view.ece && view.cwr)
		#expect(view.checksum == .max)
		#expect(view.options.count == 40)
		let matches = equalBytes(view.bytes, bytes.span)
		#expect(matches)
	}
}
