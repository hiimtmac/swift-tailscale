// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("Wire checksum Swift semantics")
struct ChecksumSwiftTests {
	@Test("Each add independently zero-pads odd inputs; even splits match contiguous bytes")
	func fragments() {
		let bytes: [UInt8] = [1, 2, 3, 4, 5]
		for split in [0, 2, 4] {
			var sum = Sum16BitWords()
			sum.add(bytes.span.extracting(..<split))
			sum.add(bytes.span.extracting(split...))
			#expect(sum.onesComplement == checksumOracle(bytes))
		}
		var sum = Sum16BitWords()
		sum.add(bytes.span.extracting(..<1))
		sum.add(bytes.span.extracting(1...))
		#expect(sum.onesComplement == checksumOracle([1, 0, 2, 3, 4, 5]))
	}

	@Test("All-one input carries, empty updates, unaligned reads and input independence")
	func accumulator() {
		for count in [0, 1, 2, 7, 8, 9, 63, 64, 65, 65535, 65536, 131073] {
			var storage = [UInt8](repeating: 0xff, count: count + 8)
			for offset in 0..<8 {
				var sum = Sum16BitWords()
				sum.add(storage.span.extracting(offset..<(offset + count)))
				sum.add(storage.span.extracting(..<0))
				#expect(
					sum.onesComplement
						== (count == 0 ? 0xffff : count == 1 ? 0xff : count % 2 == 0 ? 0 : 0xff)
				)
			}
			var sum = Sum16BitWords()
			sum.add(storage.span)
			let before = sum.onesComplement
			storage[0] = 0
			#expect(sum.onesComplement == before)
		}
	}

	@Test("Header and payload sums match the network-order oracle at every length and alignment")
	func nativeOrder() {
		var state: UInt32 = 0x9e37_79b9
		var storage = [UInt8](repeating: 0, count: 1600)
		for index in storage.indices {
			state = state &* 1_664_525 &+ 1_013_904_223
			storage[index] = UInt8(truncatingIfNeeded: state >> 24)
		}
		for pattern in [storage, [UInt8](repeating: 0, count: 1600), [UInt8](repeating: 0xff, count: 1600)] {
			for count in Array(0...67) + Array(188...196) + [255, 256, 1239, 1240, 1500, 1501] {
				for offset in 0..<4 {
					let bytes = pattern.span.extracting(offset..<(offset + count))
					let expected = checksumOracle(Array(pattern[offset..<(offset + count)]))
					var header = Sum16BitWords()
					header.add(bytes)
					let prefix: [UInt8] = [0x12, 0x34]
					var payload = Sum16BitWords()
					payload.add(prefix.span)
					payload.addPayload(bytes)
					#expect(header.onesComplement == expected)
					#expect(payload.onesComplement == checksumOracle(prefix + pattern[offset..<(offset + count)]))
				}
			}
		}
	}

	@Test("TCP checks actual options length before summing, including maximum and overflow")
	func lengths() throws {
		for header in stride(from: 20, through: 60, by: 4) {
			for layer in [ChecksumLayer.tcpIPv4, .tcpIPv6] {
				let limit: UInt64 = layer == .tcpIPv4 ? 65535 : 4_294_967_295
				#expect(
					try layer.checkedLength(
						payloadLength: limit - UInt64(header),
						headerLength: UInt64(header)
					) == limit
				)
				#expect(
					throws: ChecksumError.payloadTooLong(
						actual: limit - UInt64(header) + 1,
						maxAllowed: limit - UInt64(header),
						layer: layer
					)
				) {
					try layer.checkedLength(
						payloadLength: limit - UInt64(header) + 1,
						headerLength: UInt64(header)
					)
				}
			}
			var bytes = [UInt8](repeating: 0, count: header)
			bytes[12] = UInt8(header / 4) << 4
			let payload = [UInt8](repeating: 0xff, count: 65535 - header)
			let zero: InlineArray<4, UInt8> = .init(repeating: 0)
			let actual = try TCPHeaderView(bytes.span).calculateChecksumIPv4(
				source: zero,
				destination: zero,
				payload: payload.span
			)
			#expect(actual == checksumOracle([0, 6, 0xff, 0xff] + bytes + payload))
		}
	}

	@Test(
		"UDP uses its declared length twice, ignores stored checksum, and sums the whole supplied payload"
	)
	func udpLengthClaim() throws {
		let zero: InlineArray<4, UInt8> = .init(repeating: 0)
		let zero6: InlineArray<16, UInt8> = .init(repeating: 0)
		let payload: [UInt8] = [1, 2, 3]
		for length: UInt16 in [0, 1, 8, 11, .max] {
			let hi = UInt8(length >> 8)
			let lo = UInt8(truncatingIfNeeded: length)
			let header: [UInt8] = [0, 1, 0, 2, hi, lo, 0xab, 0xcd]
			let view = try UDPHeaderView(header.span)
			let expected = checksumOracle([0, 17, hi, lo, 0, 1, 0, 2, hi, lo] + payload)
			#expect(
				try view.calculateChecksumIPv4(source: zero, destination: zero, payload: payload.span)
					== expected
			)
			#expect(
				try view.calculateChecksumIPv6(source: zero6, destination: zero6, payload: payload.span)
					== expected
			)
		}
	}

	@Test(
		"Checksum validation detects every single-bit error in headers, payloads and IPv6 addresses"
	)
	func corruption() throws {
		for version in [4, 6] {
			let src: InlineArray<16, UInt8> = .init(repeating: 0x11)
			let dst: InlineArray<16, UInt8> = .init(repeating: 0x22)
			var message: [UInt8] = [version == 4 ? 8 : 128, 0, 0, 0, 0, 123, 1, 200, 1, 2, 3]
			let value =
				version == 4
				? try ICMPv4View(message.span).calculateChecksum()
				: try ICMPv6View(message.span).calculateChecksum(source: src, destination: dst)
			message[2] = UInt8(value >> 8)
			message[3] = UInt8(truncatingIfNeeded: value)
			#expect(try valid(message, version: version, source: src, destination: dst))
			for i in message.indices {
				for bit in 0..<8 {
					var damaged = message
					damaged[i] ^= 1 << bit
					#expect(try !valid(damaged, version: version, source: src, destination: dst))
				}
			}
			if version == 6 {
				let view = try ICMPv6View(message.span)
				for i in 0..<16 {
					for bit in 0..<8 {
						var badSrc = src
						var badDst = dst
						badSrc[i] ^= 1 << bit
						badDst[i] ^= 1 << bit
						let sourceValid = view.isChecksumValid(source: badSrc, destination: dst)
						let destinationValid = view.isChecksumValid(source: src, destination: badDst)
						#expect(!sourceValid)
						#expect(!destinationValid)
					}
				}
			}
		}
	}

	private func valid(
		_ bytes: [UInt8],
		version: Int,
		source: InlineArray<16, UInt8>,
		destination: InlineArray<16, UInt8>
	) throws -> Bool {
		if version == 4 { return try ICMPv4View(bytes.span).isChecksumValid }
		return try ICMPv6View(bytes.span).isChecksumValid(source: source, destination: destination)
	}
}
