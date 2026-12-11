// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Testing

@Suite("BLAKE2s-256")
struct Blake2sTests {
	private func hex(_ bytes: borrowing InlineArray<32, UInt8>) -> String {
		let digits = Array("0123456789abcdef".utf8)
		var text = ""
		let byteSpan = bytes.span
		for index in byteSpan.indices {
			let byte = byteSpan[index]
			text.append(Character(Unicode.Scalar(digits[Int(byte >> 4)])))
			text.append(Character(Unicode.Scalar(digits[Int(byte & 15)])))
		}
		return text
	}

	@Test("RFC 7693 Appendix B: abc")
	func rfcExample() {
		let input: InlineArray<3, UInt8> = [0x61, 0x62, 0x63]
		#expect(
			hex(Blake2s256.hash(input.span))
				== "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
		)
	}

	@Test("Empty input")
	func empty() {
		#expect(
			hex(Blake2s256().finalize())
				== "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
		)
	}

	@Test("RustCrypto blake2 0.10.6 differential vectors", arguments: blake2sVectors)
	func referenceVectors(vector: (count: Int, hex: String)) {
		let input = (0..<vector.count).map { UInt8(truncatingIfNeeded: $0) }
		#expect(hex(Blake2s256.hash(input.span)) == vector.hex)
	}

	@Test("Every two-part split, including empty updates and full final blocks")
	func everySplit() {
		for count in [0, 1, 63, 64, 65, 127, 128, 129, 255, 511, 512, 513] {
			let input = (0..<count).map { UInt8(truncatingIfNeeded: $0) }
			let expected = blake2sVectors.first { $0.count == count }!.hex
			for split in 0...count {
				var hash = Blake2s256()
				hash.update(input.span.extracting(..<split))
				hash.update(Span<UInt8>())
				hash.update(input.span.extracting(split...))
				hash.update(Span<UInt8>())
				#expect(hex(hash.finalize()) == expected)
			}
		}
	}

	@Test("Multi-block streams with varied chunk sizes and unaligned input")
	func chunks() {
		let input = (0..<4096).map { UInt8(truncatingIfNeeded: $0) }
		let expected = blake2sVectors.last!.hex
		for size in [1, 3, 7, 31, 63, 64, 65, 127, 128, 129, 1024, 4096] {
			var hash = Blake2s256()
			var offset = 0
			while offset < input.count {
				let end = min(offset + size, input.count)
				hash.update(input.span.extracting(offset..<end))
				offset = end
			}
			#expect(hex(hash.finalize()) == expected)
		}
		let padded = [UInt8(255)] + input + [UInt8(254)]
		#expect(hex(Blake2s256.hash(padded.span.extracting(1..<4097))) == expected)
	}

	@Test("Update borrows input only for the duration of the call")
	func inputIndependence() {
		var input = Array("abc".utf8)
		var hash = Blake2s256()
		hash.update(input.span)
		input[0] = 0
		#expect(
			hex(hash.finalize()) == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
		)
	}
}
