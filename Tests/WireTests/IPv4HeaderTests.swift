// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/net/ipv4_header_slice.rs.

import Testing
import Wire

@Suite("etherparse::net::ipv4_header_slice::test")
struct IPv4HeaderTests {
	@Test("from_slice")
	func fromSlice() throws {
		for sample in ipv4HeaderCases {
			let header = sample.bytes
			let padded = header + [1]
			let view = try IPv4HeaderView(padded.span)
			let matchesHeader = equalBytes(view.bytes, header.span)
			#expect(matchesHeader)
			#expect(view.headerLength == Int(sample.ihl) * 4)

			for count in 0..<header.count {
				let input = header.span.extracting(..<count)
				do {
					_ = try IPv4HeaderView(input)
					Issue.record("Accepted truncated IPv4 header")
				} catch {
					#expect(error == .truncated(required: count < 20 ? 20 : header.count, actual: count))
				}
			}
			// Preserve upstream's 0..<15 range; Swift-specific tests add version 15.
			for version: UInt8 in 0..<15 where version != 4 {
				var input = header
				input[0] = version << 4 | sample.ihl
				expectIPv4Error(input.span, .unexpectedVersion(version))
			}
			for ihl: UInt8 in 0..<5 {
				var input = header
				input[0] = 0x40 | ihl
				expectIPv4Error(input.span, .invalidHeaderLength(ihl))
			}
		}
	}

	@Test("getters")
	func getters() throws {
		for sample in ipv4HeaderCases {
			let bytes = sample.bytes
			let view = try IPv4HeaderView(bytes.span)
			let matchesBytes = equalBytes(view.bytes, bytes.span)
			#expect(matchesBytes)
			#expect(view.version == 4)
			#expect(view.ihl == sample.ihl)
			#expect(view.dscp == sample.dscp)
			#expect(view.ecn == sample.ecn)
			#expect(view.totalLength == sample.totalLength)
			#expect(view.identification == sample.identification)
			#expect(view.dontFragment == sample.dontFragment)
			#expect(view.moreFragments == sample.moreFragments)
			#expect(view.fragmentOffset == sample.fragmentOffset)
			#expect(view.timeToLive == sample.timeToLive)
			#expect(view.protocolNumber == sample.protocolNumber)
			#expect(view.headerChecksum == sample.checksum)
			let source = view.source
			let destination = view.destination
			let matchesSource = equalBytes(source.span, sample.source.span)
			#expect(matchesSource)
			let matchesDestination = equalBytes(destination.span, sample.destination.span)
			#expect(matchesDestination)
			let matchesOptions = equalBytes(view.options, sample.options.span)
			#expect(matchesOptions)
			if sample.totalLength >= view.headerLength {
				#expect(try view.payloadLength() == Int(sample.totalLength) - view.headerLength)
			} else {
				do {
					_ = try view.payloadLength()
					Issue.record("Accepted a total length smaller than the header")
				} catch {
					#expect(
						error
							== .totalLengthTooSmall(required: view.headerLength, actual: Int(sample.totalLength))
					)
				}
			}
		}
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		// A copy borrows the same bytes. Escapable-only Equatable is unnecessary.
		for sample in ipv4HeaderCases {
			let bytes = sample.bytes
			let view = try IPv4HeaderView(bytes.span)
			let copy = view
			let sameStorage = copy.bytes.isIdentical(to: view.bytes)
			#expect(sameStorage)
			let sameBytes = equalBytes(copy.bytes, view.bytes)
			#expect(sameBytes)
		}
	}

	@Test("is_fragmenting_payload")
	func fragmentation() throws {
		// The three upstream cases: no fragmentation, offset 1, and MF set.
		for (flags, checksum, expected): (UInt16, UInt16, Bool) in [
			(0x4000, 0x7a00, false), (0x4001, 0x79ff, true), (0x6000, 0x5a00, true),
		] {
			var bytes = InlineArray<20, UInt8>(repeating: 0)
			bytes[0] = 0x45
			bytes[6] = UInt8(flags >> 8)
			bytes[7] = UInt8(truncatingIfNeeded: flags)
			bytes[9] = 255
			bytes[10] = UInt8(checksum >> 8)
			bytes[11] = UInt8(truncatingIfNeeded: checksum)
			let view = try IPv4HeaderView(bytes.span)
			#expect(view.isFragmentingPayload == expected)
		}
	}

	@Test("to_header")
	func toHeader() throws {
		// Reconstruct the owned test model through the view's fields. Production
		// owned headers/builders remain 4.6; no extra production type is needed.
		for sample in ipv4HeaderCases {
			let bytes = sample.bytes
			let view = try IPv4HeaderView(bytes.span)
			var options: [UInt8] = []
			for i in view.options.indices { options.append(view.options[i]) }
			let owned = IPv4HeaderCase(
				ihl: view.ihl,
				dscp: view.dscp,
				ecn: view.ecn,
				totalLength: view.totalLength,
				identification: view.identification,
				dontFragment: view.dontFragment,
				moreFragments: view.moreFragments,
				fragmentOffset: view.fragmentOffset,
				timeToLive: view.timeToLive,
				protocolNumber: view.protocolNumber,
				checksum: view.headerChecksum,
				source: view.source,
				destination: view.destination,
				options: options
			)
			#expect(owned.bytes == bytes)
		}
	}

	@Test(
		"from_slice_unchecked",
		.disabled("not yet implemented: unchecked constructor; no unsafe API planned")
	)
	func uncheckedConstructor() {
		// Upstream input: [0, 0, 0, 0]; unchecked construction returns those bytes.
		// This intentionally invalid header cannot be passed to our checked API.
		// Retain the test path, but do not add an unsafe API to satisfy it.
	}
}

func expectIPv4Error(
	_ bytes: Span<UInt8>,
	_ expected: IPv4HeaderError
) {
	do {
		_ = try IPv4HeaderView(bytes)
		Issue.record("Accepted invalid IPv4 header")
	} catch {
		#expect(error == expected)
	}
}

func equalBytes(
	_ first: Span<UInt8>,
	_ second: Span<UInt8>
) -> Bool {
	guard first.count == second.count else { return false }
	for i in first.indices where first[i] != second[i] { return false }
	return true
}
