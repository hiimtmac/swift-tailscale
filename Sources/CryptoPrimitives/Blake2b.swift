// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RFC 7693 BLAKE2b, for Argon2 (RFC 9106). The 64-bit sibling of Blake2s256.

/// One-shot, unkeyed BLAKE2b with a digest of 1 to 64 bytes.
enum Blake2b {
	private static let initialWords: [UInt64] = [
		0x6a09_e667_f3bc_c908, 0xbb67_ae85_84ca_a73b, 0x3c6e_f372_fe94_f82b, 0xa54f_f53a_5f1d_36f1,
		0x510e_527f_ade6_82d1, 0x9b05_688c_2b3e_6c1f, 0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179,
	]

	private static let schedule: [[Int]] = [
		[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
		[14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
		[11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
		[7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
		[9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
		[2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
		[12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
		[13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
		[6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
		[10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
	]

	static func hash(
		_ input: [UInt8],
		count: Int
	) -> [UInt8] {
		precondition((1...64).contains(count))
		var state = initialWords
		state[0] ^= 0x0101_0000 | UInt64(count)
		var offset = 0
		repeat {
			let used = min(128, input.count - offset)
			let isFinal = offset + used == input.count
			var message = [UInt64](repeating: 0, count: 16)
			for index in 0..<used {
				message[index / 8] |= UInt64(input[offset + index]) << UInt64(index % 8 * 8)
			}
			offset += used
			var work = state + initialWords
			work[12] ^= UInt64(offset)
			if isFinal { work[14] = ~work[14] }
			for round in 0..<12 {
				let order = schedule[round % 10]
				for step in 0..<8 {
					let column = step % 4
					let shift = step < 4 ? 0 : 1
					mix(
						&work,
						column,
						4 + (column + shift) % 4,
						8 + (column + shift * 2) % 4,
						12 + (column + shift * 3) % 4,
						message[order[step * 2]],
						message[order[step * 2 + 1]]
					)
				}
			}
			for index in 0..<8 { state[index] ^= work[index] ^ work[index + 8] }
		} while offset < input.count
		return (0..<count).map { UInt8(truncatingIfNeeded: state[$0 / 8] >> UInt64($0 % 8 * 8)) }
	}

	private static func mix(
		_ words: inout [UInt64],
		_ a: Int,
		_ b: Int,
		_ c: Int,
		_ d: Int,
		_ x: UInt64,
		_ y: UInt64
	) {
		words[a] = words[a] &+ words[b] &+ x
		words[d] = (words[d] ^ words[a]).rotatedRight(by: 32)
		words[c] = words[c] &+ words[d]
		words[b] = (words[b] ^ words[c]).rotatedRight(by: 24)
		words[a] = words[a] &+ words[b] &+ y
		words[d] = (words[d] ^ words[a]).rotatedRight(by: 16)
		words[c] = words[c] &+ words[d]
		words[b] = (words[b] ^ words[c]).rotatedRight(by: 63)
	}
}

extension UInt64 {
	func rotatedRight(by count: UInt64) -> UInt64 {
		self &>> count | self &<< (64 - count)
	}
}
