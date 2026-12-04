// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/transport/icmpv4_slice.rs.

import Testing
import Wire

@Suite("etherparse::transport::icmpv4_slice::test")
struct ICMPv4Tests {
	@Test("from_slice")
	func fromSlice() throws {
		for count in 0..<8 {
			let bytes = Array(repeating: UInt8(0), count: count)
			expectICMP4Error(bytes.span, .truncated(required: 8, actual: count))
		}
		for count in 8..<1024 {
			let bytes = Array(repeating: UInt8(0), count: count)
			let view = try ICMPv4View(bytes.span)
			let identical = view.bytes.isIdentical(to: bytes.span)
			#expect(identical)
		}
		for type: UInt8 in [13, 14] {
			for count in 8..<26 {
				var bytes = Array(repeating: UInt8(0), count: count)
				bytes[0] = type
				if count == 20 {
					let view = try ICMPv4View(bytes.span)
					#expect(view.headerLength == 20)
				} else {
					expectICMP4Error(bytes.span, .timestampLength(type: type, actual: count))
				}
			}
			for code in UInt8(1)...UInt8.max {
				let bytes: [UInt8] = [type, code, 0, 0, 0, 0, 0, 0]
				let view = try ICMPv4View(bytes.span)
				#expect(view.headerLength == 8)
			}
		}
	}

	@Test("type_u8")
	func type_u8() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv4View(bytes.span)
			#expect(view.type == bytes[0])
		}
	}

	@Test("code_u8")
	func code_u8() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv4View(bytes.span)
			#expect(view.code == bytes[1])
		}
	}

	@Test("checksum")
	func checksum() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv4View(bytes.span)
			#expect(view.checksum == UInt16(bytes[2]) << 8 | UInt16(bytes[3]))
		}
	}

	@Test("bytes5to8")
	func bytes5to8() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv4View(bytes.span)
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
				let view = try ICMPv4View(bytes.span)
				#expect(view.headerLength == ((type == 13 || type == 14) && code == 0 ? 20 : 8))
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
					let timestamp = (type == 13 || type == 14) && code == 0
					bytes += (0..<(timestamp ? 12 : count)).map { UInt8($0) }
					let view = try ICMPv4View(bytes.span)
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
			let view = try ICMPv4View(bytes.span)
			let identical = view.bytes.isIdentical(to: bytes.span)
			#expect(identical)
		}
	}

	@Test("clone_eq")
	func cloneEquality() throws {
		for bytes in icmpPropertyBytes {
			let view = try ICMPv4View(bytes.span)
			let copy = view
			let identical = copy.bytes.isIdentical(to: view.bytes)
			#expect(identical)
		}
	}

	@Test("header")
	func header() throws {
		// Swift exposes the owned semantic value and checksum separately.
		try compareICMPReference(icmpv4ReferenceCases, version: 4)
	}

	@Test("icmp_type")
	func icmpType() throws {
		// Rust-generated expectations cover every recognized type with all 256 codes,
		// every unknown type, and each associated value, in aligned/unaligned storage.
		try compareICMPReference(icmpv4ReferenceCases, version: 4)
	}
}

func expectICMP4Error(
	_ bytes: Span<UInt8>,
	_ expected: ICMPv4Error
) {
	do {
		_ = try ICMPv4View(bytes)
		Issue.record("Accepted invalid ICMPv4 message")
	} catch {
		#expect(error == expected)
	}
}
