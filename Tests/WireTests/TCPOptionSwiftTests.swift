// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("TCP option boundaries and value ownership")
struct TCPOptionSwiftTests {
	@Test func endAndNoop() throws {
		for bytes: [UInt8] in [[], [0], [0, 255], [1], [1, 0, 255], Array(repeating: 1, count: 40)] {
			var iterator = TCPOptionsIterator(bytes.span)
			let count = bytes.prefix(while: { $0 == 1 }).count
			for index in 0..<count {
				#expect(try iterator.next() == .noop)
				let same = iterator.rest.isIdentical(to: bytes.span.extracting((index + 1)...))
				#expect(same)
			}
			#expect(try iterator.next() == nil)
			#expect(try iterator.next() == nil)
			#expect(iterator.rest.count == 0)
		}
	}

	@Test func everyKindAndLength() throws {
		for id: UInt8 in 0...255 where ![0, 1, 2, 3, 4, 5, 8].contains(id) {
			try expectTCPOptionError([id], .unknownID(id))
		}
		for (id, length): (UInt8, UInt8) in [(2, 4), (3, 3), (4, 2), (8, 10)] {
			for size: UInt8 in 0...255 where size != length {
				try expectTCPOptionError(
					[id, size] + Array(repeating: 0, count: Int(length) - 2),
					.unexpectedSize(optionID: id, size: size)
				)
				if length > 2 {
					try expectTCPOptionError(
						[id, size],
						.unexpectedEnd(optionID: id, expected: length, actual: 2)
					)
				}
			}
		}
		for size: UInt8 in 0...255 where ![10, 18, 26, 34].contains(size) {
			try expectTCPOptionError([5, size], .unexpectedSize(optionID: 5, size: size))
		}
	}

	@Test func valuesUnalignedAndOwned() throws {
		// Values are decoded, not normalized by connection policy: scale 255,
		// zero MSS, and reversed/duplicate/wrapping SACK ranges are preserved.
		let bytes: [UInt8] = [
			2, 4, 0, 0, 2, 4, 255, 255, 3, 3, 255,
			5, 34, 255, 255, 255, 255, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1,
			0, 0, 0, 2, 0, 0, 0, 1, 8, 10, 255, 255, 255, 255, 0, 0, 0, 0,
		]
		for offset in 0..<8 {
			let storage = Array(repeating: UInt8(99), count: offset) + bytes
			var iterator = TCPOptionsIterator(storage.span.extracting(offset...))
			for expected in [
				"mss,0", "mss,65535", "ws,255", "sack,4294967295,0,0,0,2,1,2,1", "ts,4294967295,0",
			] {
				let decoded = try iterator.next()
				#expect(try (#require(decoded)).tcpOptionRecord() == expected)
			}
			#expect(try iterator.next() == nil)
		}
		let owned = try localOption()
		#expect(owned.tcpOptionRecord() == "sack,1,2")
		#expect(owned == owned)
	}

	private func localOption() throws -> TCPOption {
		let bytes: InlineArray<10, UInt8> = [5, 10, 0, 0, 0, 1, 0, 0, 0, 2]
		var iterator = TCPOptionsIterator(bytes.span)
		let decoded = try iterator.next()
		return try #require(decoded)
	}

	@Test func copiedProgressAndHeaderBoundary() throws {
		let bytes: [UInt8] = [1, 2, 4, 0, 1, 255]
		var iterator = TCPOptionsIterator(bytes.span)
		#expect(try iterator.next() == .noop)
		var copy = iterator
		#expect(try iterator.next() == .maximumSegmentSize(1))
		#expect(copy.rest.count == 5)
		#expect(try copy.next() == .maximumSegmentSize(1))
		do { _ = try copy.next() } catch {
			#expect(error == .unknownID(255))
		}
		#expect(iterator.rest.count == 1)

		var packet = Array(repeating: UInt8(0), count: 20)
		packet[12] = 0x60
		packet += [1, 1, 1, 8] + Array(repeating: 10, count: 40)
		let header = try TCPHeaderView(packet.span)
		var options = header.optionsIterator()
		for _ in 0..<3 { #expect(try options.next() == .noop) }
		do {
			_ = try options.next()
			Issue.record("Read option bytes from TCP payload")
		} catch {
			#expect(error == .unexpectedEnd(optionID: 8, expected: 10, actual: 1))
		}
	}
}
