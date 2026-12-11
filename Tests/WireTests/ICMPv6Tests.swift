// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/transport/icmpv6_slice.rs.

import Testing
import Wire

@Suite("etherparse::transport::icmpv6_slice::test")
struct ICMPv6Tests {
	@Test("from_slice")
	func fromSlice() throws {
		for count in 0..<8 {
			let bytes = Array(repeating: UInt8(0), count: count)
			expectICMP6Error(bytes.span, .truncated(required: 8, actual: count))
		}
		for count in 8..<1024 {
			let bytes = Array(repeating: UInt8(0), count: count)
			let view = try ICMPv6View(bytes.span)
			let identical = view.bytes.isIdentical(to: bytes.span)
			#expect(identical)
		}
	}

	@Test("from_slice_too_big_error")
	func tooBig() throws {
		// Exercise the constructor's length validator without fabricating an invalid span.
		try ICMPv6View.validateLength(UInt64(UInt32.max))
		for count in [UInt64(UInt32.max) + 1, UInt64(Int64.max)] {
			do {
				try ICMPv6View.validateLength(count)
				Issue.record("Accepted oversized ICMPv6 message")
			} catch {
				#expect(error == .tooLong(actual: count))
			}
		}
	}

	@Test("type_u8")
	func type_u8() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv6View(bytes.span)
			#expect(view.type == bytes[0])
		}
	}

	@Test("code_u8")
	func code_u8() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv6View(bytes.span)
			#expect(view.code == bytes[1])
		}
	}

	@Test("checksum")
	func checksum() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv6View(bytes.span)
			#expect(view.checksum == UInt16(bytes[2]) << 8 | UInt16(bytes[3]))
		}
	}

	@Test("bytes5to8")
	func bytes5to8() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv6View(bytes.span)
			let owned = view.bytes5to8
			for i in 0..<4 { #expect(owned[i] == bytes[i + 4]) }
		}
	}

	@Test("header_len")
	func headerLength() throws {
		for type in UInt8.min...UInt8.max {
			for code: UInt8 in [0, 1, 2, 10, 255] {
				var bytes = Array(repeating: UInt8(0), count: 20)
				bytes[0] = type
				bytes[1] = code
				let view = try ICMPv6View(bytes.span)
				#expect(view.headerLength == 8)
			}
		}
	}

	@Test("payload")
	func payload() throws {
		for type in UInt8.min...UInt8.max {
			for code: UInt8 in [0, 1, 2, 10, 255] {
				for count in 8..<26 {
					var bytes = Array(repeating: UInt8(0), count: 8)
					bytes[0] = type
					bytes[1] = code
					let timestamp = false
					bytes += (0..<(timestamp ? 12 : count)).map { UInt8($0) }
					let view = try ICMPv6View(bytes.span)
					let expected = bytes.span.extracting((timestamp ? 20 : 8)...)
					let identical = view.payload.isIdentical(to: expected)
					#expect(identical)
				}
			}
		}
	}

	@Test("slice")
	func slice() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv6View(bytes.span)
			let identical = view.bytes.isIdentical(to: bytes.span)
			#expect(identical)
		}
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv6View(bytes.span)
			let copy = view
			let identical = copy.bytes.isIdentical(to: view.bytes)
			#expect(identical)
		}
	}

	@Test("header")
	func header() throws {
		// Swift exposes the owned semantic value and checksum separately.
		try compareICMPReference(icmpv6ReferenceCases, version: 6)
	}

	@Test("icmp_type")
	func icmpType() throws {
		// Rust-generated expectations cover every recognized type with all 256 codes,
		// every unknown type, and each associated value, in aligned/unaligned storage.
		try compareICMPReference(icmpv6ReferenceCases, version: 6)
	}

	@Test("is_checksum_valid")
	func checksumValidation() throws {
		// Retained reference inputs/expected outputs: icmpv6ChecksumCases.
		// Each row: source | destination | message | expected validity.
		// Includes valid packets, byte corruption in packet/source/destination,
		// and two appended zero bytes, matching the upstream property test.
		for row in icmpv6ChecksumCases.split(separator: "\n") {
			let fields = row.split(separator: "|", omittingEmptySubsequences: false)
			let src = checksumDecimal(fields[0])
			let dst = checksumDecimal(fields[1])
			let bytes = checksumDecimal(fields[2])
			let source: InlineArray<16, UInt8> = InlineArray { src[$0] }
			let destination: InlineArray<16, UInt8> = InlineArray { dst[$0] }
			let view = try ICMPv6View(bytes.span)
			#expect(view.isChecksumValid(source: source, destination: destination) == (fields[3] == "1"))
		}
	}
}

func expectICMP6Error(
	_ bytes: Span<UInt8>,
	_ expected: ICMPv6Error
) {
	do {
		_ = try ICMPv6View(bytes)
		Issue.record("Accepted invalid ICMPv6 message")
	} catch {
		#expect(error == expected)
	}
}
