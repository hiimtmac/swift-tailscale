// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/transport/tcp_header_slice.rs.

import Testing
import Wire

@Suite("etherparse::transport::tcp_header_slice::test")
struct TCPHeaderTests {
	@Test("from_slice")
	func fromSlice() throws {
		for sample in tcpHeaderCases {
			let bytes = sample.bytes
			let padded = bytes + Array(repeating: UInt8(0), count: 60 - bytes.count)
			let view = try TCPHeaderView(padded.span)
			let matches = equalBytes(view.bytes, bytes.span)
			#expect(matches)
			for offset: UInt8 in 0..<5 {
				var invalid = bytes
				invalid[12] = invalid[12] & 15 | offset << 4
				expectTCPError(invalid.span, .dataOffsetTooSmall(offset))
			}
			for count in 0..<bytes.count {
				expectTCPError(
					bytes.span.extracting(..<count),
					.truncated(required: count < 20 ? 20 : bytes.count, actual: count)
				)
			}
		}
	}

	@Test("getters")
	func getters() throws {
		for sample in tcpHeaderCases {
			let bytes = sample.bytes
			let view = try TCPHeaderView(bytes.span)
			#expect(view.sourcePort == sample.sourcePort)
			#expect(view.destinationPort == sample.destinationPort)
			#expect(view.sequenceNumber == sample.sequenceNumber)
			#expect(view.acknowledgmentNumber == sample.acknowledgmentNumber)
			#expect(view.dataOffset == UInt8(5 + sample.options.count / 4))
			#expect(view.ns == (sample.flags & 0x100 != 0))
			#expect(view.fin == (sample.flags & 1 != 0))
			#expect(view.syn == (sample.flags & 2 != 0))
			#expect(view.rst == (sample.flags & 4 != 0))
			#expect(view.psh == (sample.flags & 8 != 0))
			#expect(view.ack == (sample.flags & 16 != 0))
			#expect(view.urg == (sample.flags & 32 != 0))
			#expect(view.ece == (sample.flags & 64 != 0))
			#expect(view.cwr == (sample.flags & 128 != 0))
			#expect(view.windowSize == sample.windowSize)
			#expect(view.checksum == sample.checksum)
			#expect(view.urgentPointer == sample.urgentPointer)
			let matches = equalBytes(view.options, sample.options.span)
			#expect(matches)
		}
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		for sample in tcpHeaderCases {
			let bytes = sample.bytes
			let view = try TCPHeaderView(bytes.span)
			let copy = view
			let sameStorage = copy.bytes.isIdentical(to: view.bytes)
			#expect(sameStorage)
			let matches = equalBytes(copy.bytes, view.bytes)
			#expect(matches)
		}
	}

	@Test("to_header")
	func toHeader() throws {
		// Owned reconstruction is test-only; production builders have PacketBuilderTests.
		for sample in tcpHeaderCases {
			let bytes = sample.bytes
			let view = try TCPHeaderView(bytes.span)
			var flags: UInt16 = view.ns ? 0x100 : 0
			for (bit, enabled) in [
				view.fin, view.syn, view.rst, view.psh, view.ack, view.urg, view.ece, view.cwr,
			].enumerated() {
				if enabled { flags |= 1 << bit }
			}
			let options = view.options
			let owned = TCPHeaderCase(
				sourcePort: view.sourcePort,
				destinationPort: view.destinationPort,
				sequenceNumber: view.sequenceNumber,
				acknowledgmentNumber: view.acknowledgmentNumber,
				flags: flags,
				windowSize: view.windowSize,
				checksum: view.checksum,
				urgentPointer: view.urgentPointer,
				options: options.indices.map { options[$0] }
			)
			#expect(owned.bytes == bytes)
		}
	}

	@Test("options_iterator")
	func optionsIterator() throws {
		for sample in tcpHeaderCases {
			let bytes = sample.bytes
			let view = try TCPHeaderView(bytes.span)
			var actual = view.optionsIterator()
			var expected = TCPOptionsIterator(sample.options.span)
			let matches = equalBytes(actual.rest, expected.rest)
			#expect(matches)
			while !actual.rest.isEmpty {
				do {
					let option = try actual.next()
					#expect(try option == (expected.next()))
				} catch {
					let actualError = error
					do {
						_ = try expected.next()
						Issue.record("Header and raw option iterators disagree")
					} catch {
						#expect(error == actualError)
					}
				}
				#expect(actual.rest.count == expected.rest.count)
			}
			#expect(try actual.next() == nil)
		}
	}
}

func expectTCPError(
	_ bytes: Span<UInt8>,
	_ expected: TCPHeaderError
) {
	do {
		_ = try TCPHeaderView(bytes)
		Issue.record("Accepted invalid TCP header")
	} catch {
		#expect(error == expected)
	}
}
