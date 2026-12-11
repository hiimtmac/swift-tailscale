// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/transport/udp_header_slice.rs.

import Testing
import Wire

@Suite("etherparse::transport::udp_header_slice::test")
struct UDPHeaderTests {
	@Test("from_slice")
	func fromSlice() throws {
		for sample in udpHeaderCases {
			let bytes = sample.bytes
			for padding in 0..<20 {
				let input = bytes + Array(repeating: UInt8(padding), count: padding)
				let view = try UDPHeaderView(input.span)
				let matches = equalBytes(view.bytes, bytes.span)
				#expect(matches)
			}
			for count in 0..<8 {
				expectUDPError(bytes.span.extracting(..<count), .truncated(required: 8, actual: count))
			}
		}
	}

	@Test("getters")
	func getters() throws {
		for sample in udpHeaderCases {
			let bytes = sample.bytes
			let view = try UDPHeaderView(bytes.span)
			#expect(view.sourcePort == sample.sourcePort)
			#expect(view.destinationPort == sample.destinationPort)
			#expect(view.length == sample.length)
			#expect(view.checksum == sample.checksum)
		}
	}

	@Test("to_header")
	func toHeader() throws {
		for sample in udpHeaderCases {
			let bytes = sample.bytes
			let view = try UDPHeaderView(bytes.span)
			let owned = UDPHeaderCase(
				sourcePort: view.sourcePort,
				destinationPort: view.destinationPort,
				length: view.length,
				checksum: view.checksum
			)
			#expect(owned.bytes == bytes)
		}
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		for sample in udpHeaderCases {
			let bytes = sample.bytes
			let view = try UDPHeaderView(bytes.span)
			let copy = view
			let sameStorage = copy.bytes.isIdentical(to: view.bytes)
			#expect(sameStorage)
			let matches = equalBytes(copy.bytes, view.bytes)
			#expect(matches)
		}
	}
}

func expectUDPError(
	_ bytes: Span<UInt8>,
	_ expected: UDPHeaderError
) {
	do {
		_ = try UDPHeaderView(bytes)
		Issue.record("Accepted truncated UDP header")
	} catch {
		#expect(error == expected)
	}
}
