// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/transport/tcp_options_iterator.rs.

import Testing
import Wire

@Suite("etherparse::transport::tcp_options_iterator::test")
struct TCPOptionsIteratorTests {
	@Test("from_slice_and_rest")
	func fromSliceAndRest() {
		let bytes: [UInt8] = [1, 1, 2, 4]
		let iterator = TCPOptionsIterator(bytes.span)
		let identical = iterator.rest.isIdentical(to: bytes.span)
		#expect(identical)
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		let bytes: [UInt8] = [0]
		var iterator = TCPOptionsIterator(bytes.span)
		let copy = iterator
		let identical = copy.rest.isIdentical(to: iterator.rest)
		#expect(identical)
		#expect(try iterator.next() == nil)
		#expect(copy.rest.count == 1)
	}

	@Test("next")
	func next() throws {
		// Original complete byte sequence, including the four SACK lengths and
		// ignored bytes after END. Direct option slices need not fit a TCP header.
		let bytes: [UInt8] = [
			1, 1, 2, 4, 0, 1, 3, 3, 2, 4, 2,
			5, 10, 0, 0, 0, 10, 0, 0, 0, 11,
			5, 18, 0, 0, 0, 12, 0, 0, 0, 13, 0, 0, 0, 14, 0, 0, 0, 15,
			5, 26, 0, 0, 0, 16, 0, 0, 0, 17, 0, 0, 0, 18, 0, 0, 0, 19,
			0, 0, 0, 20, 0, 0, 0, 21,
			5, 34, 0, 0, 0, 22, 0, 0, 0, 23, 0, 0, 0, 24, 0, 0, 0, 25,
			0, 0, 0, 26, 0, 0, 0, 27, 0, 0, 0, 28, 0, 0, 0, 29,
			8, 10, 0, 0, 0, 30, 0, 0, 0, 31, 0, 0, 0, 0, 0,
		]
		var iterator = TCPOptionsIterator(bytes.span)
		for expected in [
			"nop", "nop", "mss,1", "ws,2", "permitted", "sack,10,11",
			"sack,12,13,14,15", "sack,16,17,18,19,20,21",
			"sack,22,23,24,25,26,27,28,29", "ts,30,31",
		] {
			let decoded = try iterator.next()
			let value = try #require(decoded)
			#expect(value.tcpOptionRecord() == expected)
		}
		#expect(try iterator.next() == nil)
		#expect(iterator.rest.count == 0)

		try expectTCPOptionError([255, 2] + Array(repeating: 0, count: 32), .unknownID(255))
		for (id, length): (UInt8, Int) in [
			(2, 4), (3, 3), (2, 4), (4, 2), (5, 10), (5, 18), (5, 26), (5, 34), (8, 10),
		] {
			let data = [id, UInt8(length)] + Array(repeating: UInt8(0), count: length - 2)
			// Include the original range and the missing final-byte boundary.
			for count in 1..<length {
				try expectTCPOptionError(
					Array(data.prefix(count)),
					.unexpectedEnd(
						optionID: id,
						expected: id == 5 && count < 2 ? 2 : UInt8(length),
						actual: count
					)
				)
			}
		}
		for (id, length): (UInt8, UInt8) in [
			(2, 3), (2, 5), (3, 2), (3, 4), (2, 3), (2, 5), (4, 1), (4, 3),
			(5, 9), (5, 11), (5, 17), (5, 19), (5, 25), (5, 27), (5, 33), (5, 35),
			(8, 9), (8, 11),
		] {
			try expectTCPOptionError(
				[id, length] + Array(repeating: 0, count: 32),
				.unexpectedSize(optionID: id, size: length)
			)
		}
	}
}

func expectTCPOptionError(
	_ bytes: [UInt8],
	_ expected: TCPOptionReadError
) throws {
	var iterator = TCPOptionsIterator(bytes.span)
	do {
		_ = try iterator.next()
		Issue.record("Accepted malformed TCP option")
	} catch {
		#expect(error == expected)
	}
	#expect(iterator.rest.count == 0)
	#expect(try iterator.next() == nil)
	#expect(try iterator.next() == nil)
}

extension TCPOption {
	func tcpOptionRecord() -> String {
		switch self {
		case .noop: "nop"
		case .maximumSegmentSize(let size): "mss,\(size)"
		case .windowScale(let shift): "ws,\(shift)"
		case .selectiveAcknowledgmentPermitted: "permitted"
		case .selectiveAcknowledgment(let blocks):
			"sack" + (0..<blocks.count).map { ",\(blocks[$0].leftEdge),\(blocks[$0].rightEdge)" }.joined()
		case .timestamp(let value, let echo): "ts,\(value),\(echo)"
		}
	}
}
