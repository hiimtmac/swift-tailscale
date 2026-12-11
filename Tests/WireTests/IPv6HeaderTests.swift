// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/net/ipv6_header_slice.rs.

import Testing
import Wire

@Suite("etherparse::net::ipv6_header_slice::test")
struct IPv6HeaderTests {
	@Test("from_slice")
	func fromSlice() throws {
		for sample in ipv6HeaderCases {
			let bytes = sample.bytes
			let view = try IPv6HeaderView(bytes.span)
			let matches = equalBytes(view.bytes, bytes.span)
			#expect(matches)
			for version: UInt8 in 0...15 where version != 6 {
				var invalid = bytes
				invalid[0] = (invalid[0] & 15) | version << 4
				expectIPv6Error(invalid.span, .unexpectedVersion(version))
			}
			for count in 0..<40 {
				expectIPv6Error(bytes.span.extracting(..<count), .truncated(required: 40, actual: count))
			}
		}
	}

	@Test("getters")
	func getters() throws {
		for sample in ipv6HeaderCases {
			let bytes = sample.bytes
			let view = try IPv6HeaderView(bytes.span)
			let matches = equalBytes(view.bytes, bytes.span)
			#expect(matches)
			#expect(view.version == 6)
			#expect(view.headerLength == 40)
			#expect(view.trafficClass == sample.trafficClass)
			#expect(view.dscp == sample.trafficClass >> 2)
			#expect(view.ecn == sample.trafficClass & 3)
			#expect(view.flowLabel == sample.flowLabel)
			#expect(view.payloadLength == sample.payloadLength)
			#expect(view.nextHeader == sample.nextHeader)
			#expect(view.hopLimit == sample.hopLimit)
			// Rust's source_addr/destination_addr wrap these same 16 octets in Ipv6Addr.
			// Owned inline octets are the Swift address representation at this layer.
			let source = view.source
			let destination = view.destination
			let matchesSource = equalBytes(source.span, sample.source.span)
			let matchesDestination = equalBytes(destination.span, sample.destination.span)
			#expect(matchesSource)
			#expect(matchesDestination)
		}
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		for sample in ipv6HeaderCases {
			let bytes = sample.bytes
			let view = try IPv6HeaderView(bytes.span)
			let copy = view
			let identical = copy.bytes.isIdentical(to: view.bytes)
			let matches = equalBytes(copy.bytes, view.bytes)
			#expect(identical)
			#expect(matches)
		}
	}

	@Test("to_header")
	func toHeader() throws {
		// Reconstruct an owned test model. Production builders have PacketBuilderTests.
		for sample in ipv6HeaderCases {
			let bytes = sample.bytes
			let view = try IPv6HeaderView(bytes.span)
			let owned = IPv6HeaderCase(
				trafficClass: view.trafficClass,
				flowLabel: view.flowLabel,
				payloadLength: view.payloadLength,
				nextHeader: view.nextHeader,
				hopLimit: view.hopLimit,
				source: view.source,
				destination: view.destination
			)
			#expect(owned.bytes == bytes)
		}
	}

	@Test(
		"from_slice_unchecked",
		.disabled("not yet implemented: unchecked constructor; no unsafe API planned")
	)
	func uncheckedConstructor() {
		// Upstream inputs: ipv6_any() headers, serialized with to_bytes().
		// Expected: an unchecked view returning the same bytes. The active
		// from_slice/getters cases cover these inputs through the checked API.
	}
}

func expectIPv6Error(
	_ bytes: Span<UInt8>,
	_ expected: IPv6HeaderError
) {
	do {
		_ = try IPv6HeaderView(bytes)
		Issue.record("Accepted invalid IPv6 header")
	} catch {
		#expect(error == expected)
	}
}
