// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Argon2i version 1.3 (RFC 9106). Tailnet Lock uses it to check a disablement
/// secret, so lanes run in sequence: it is rare, and the result is the same.
package enum Argon2i {
	private static let blockWords = 128
	private static let slices = 4

	package static func hash(
		password: [UInt8],
		salt: [UInt8],
		passes: Int,
		memoryKiB: Int,
		lanes: Int,
		outputLength: Int
	) -> [UInt8] {
		precondition(passes > 0 && lanes > 0 && outputLength >= 4)
		var seed: [UInt8] = []
		for value in [lanes, outputLength, memoryKiB, passes, 0x13, 1] { seed.append(word: value) }
		seed.append(word: password.count)
		seed += password
		seed.append(word: salt.count)
		seed += salt
		// No secret key or associated data.
		seed.append(word: 0)
		seed.append(word: 0)
		let initial = Blake2b.hash(seed, count: 64)

		let segment = max(memoryKiB / (slices * lanes), 2)
		let laneLength = segment * slices
		let blockCount = laneLength * lanes
		var memory = [UInt64](repeating: 0, count: blockCount * blockWords)
		for lane in 0..<lanes {
			for column in 0..<2 {
				var input = initial
				input.append(word: column)
				input.append(word: lane)
				let bytes = expand(input, count: 1024)
				let base = (lane * laneLength + column) * blockWords
				for index in 0..<1024 {
					memory[base + index / 8] |= UInt64(bytes[index]) << UInt64(index % 8 * 8)
				}
			}
		}

		for pass in 0..<passes {
			for slice in 0..<slices {
				for lane in 0..<lanes {
					fill(
						&memory,
						pass: pass,
						slice: slice,
						lane: lane,
						passes: passes,
						lanes: lanes,
						segment: segment
					)
				}
			}
		}

		var last = [UInt8]()
		last.reserveCapacity(1024)
		for word in 0..<blockWords {
			var value: UInt64 = 0
			for lane in 0..<lanes {
				value ^= memory[((lane + 1) * laneLength - 1) * blockWords + word]
			}
			for index in 0..<8 { last.append(UInt8(truncatingIfNeeded: value >> UInt64(index * 8))) }
		}
		return expand(last, count: outputLength)
	}

	/// RFC 9106 section 3.3's variable-length hash.
	private static func expand(
		_ input: [UInt8],
		count: Int
	) -> [UInt8] {
		var prefixed: [UInt8] = []
		prefixed.append(word: count)
		prefixed += input
		guard count > 64 else { return Blake2b.hash(prefixed, count: count) }
		var block = Blake2b.hash(prefixed, count: 64)
		var output = Array(block[..<32])
		while count - output.count > 64 {
			block = Blake2b.hash(block, count: 64)
			output += block[..<32]
		}
		return output + Blake2b.hash(block, count: count - output.count)
	}

	private static func fill(
		_ memory: inout [UInt64],
		pass: Int,
		slice: Int,
		lane: Int,
		passes: Int,
		lanes: Int,
		segment: Int
	) {
		let laneLength = segment * slices
		var input = [UInt64](repeating: 0, count: blockWords)
		input[0] = UInt64(pass)
		input[1] = UInt64(lane)
		input[2] = UInt64(slice)
		input[3] = UInt64(laneLength * lanes)
		input[4] = UInt64(passes)
		input[5] = 1
		let zero = [UInt64](repeating: 0, count: blockWords)
		var addresses = zero
		for index in 0..<segment {
			if index % blockWords == 0 {
				input[6] += 1
				var once = zero
				compress(zero, 0, input, 0, into: &once, 0, accumulate: false)
				addresses = zero
				compress(zero, 0, once, 0, into: &addresses, 0, accumulate: false)
			}
			if pass == 0, slice == 0, index < 2 { continue }
			let random = addresses[index % blockWords]
			let referenceLane =
				pass == 0 && slice == 0 ? lane : Int((random >> 32) % UInt64(lanes))
			let isSameLane = referenceLane == lane

			// The reference set is what is already filled: the finished slices, plus
			// this segment's earlier blocks when staying in this lane.
			var area = (pass == 0 ? slice : slices - 1) * segment
			if isSameLane { area += index - 1 } else if index == 0 { area -= 1 }
			let low = random & 0xffff_ffff
			let square = (low * low) >> 32
			let relative = area - 1 - Int((UInt64(area) * square) >> 32)
			let start = pass == 0 ? 0 : (slice + 1) % slices * segment
			let reference = referenceLane * laneLength + (start + relative) % laneLength

			let column = slice * segment + index
			let current = lane * laneLength + column
			let previous = lane * laneLength + (column + laneLength - 1) % laneLength
			compress(
				in: &memory,
				previous * blockWords,
				reference * blockWords,
				current * blockWords,
				accumulate: pass > 0
			)
		}
	}

	private static func compress(
		_ left: [UInt64],
		_ leftBase: Int,
		_ right: [UInt64],
		_ rightBase: Int,
		into output: inout [UInt64],
		_ base: Int,
		accumulate: Bool
	) {
		var block: InlineArray<128, UInt64> = InlineArray { left[leftBase + $0] ^ right[rightBase + $0] }
		let mixed = block
		permute(&block)
		for index in 0..<blockWords {
			let value = block[index] ^ mixed[index]
			output[base + index] = accumulate ? output[base + index] ^ value : value
		}
	}

	private static func compress(
		in memory: inout [UInt64],
		_ left: Int,
		_ right: Int,
		_ base: Int,
		accumulate: Bool
	) {
		var block: InlineArray<128, UInt64> = InlineArray { memory[left + $0] ^ memory[right + $0] }
		let mixed = block
		permute(&block)
		for index in 0..<blockWords {
			let value = block[index] ^ mixed[index]
			memory[base + index] = accumulate ? memory[base + index] ^ value : value
		}
	}

	/// BLAKE2b's round over the rows, then the columns, of an 8 by 8 matrix of
	/// 16-byte registers.
	private static func permute(_ block: inout InlineArray<128, UInt64>) {
		for row in 0..<8 { round(&block, base: row * 16, pair: 2) }
		for column in 0..<8 { round(&block, base: column * 2, pair: 16) }
	}

	private static func round(
		_ block: inout InlineArray<128, UInt64>,
		base: Int,
		pair: Int
	) {
		// Word n of the 16-word state is half of register n / 2.
		func at(_ word: Int) -> Int { base + word / 2 * pair + word % 2 }
		for column in 0..<4 {
			mix(&block, at(column), at(4 + column), at(8 + column), at(12 + column))
		}
		for column in 0..<4 {
			mix(
				&block,
				at(column),
				at(4 + (column + 1) % 4),
				at(8 + (column + 2) % 4),
				at(12 + (column + 3) % 4)
			)
		}
	}

	private static func mix(
		_ block: inout InlineArray<128, UInt64>,
		_ a: Int,
		_ b: Int,
		_ c: Int,
		_ d: Int
	) {
		block[a] = multiplyAdd(block[a], block[b])
		block[d] = (block[d] ^ block[a]).rotatedRight(by: 32)
		block[c] = multiplyAdd(block[c], block[d])
		block[b] = (block[b] ^ block[c]).rotatedRight(by: 24)
		block[a] = multiplyAdd(block[a], block[b])
		block[d] = (block[d] ^ block[a]).rotatedRight(by: 16)
		block[c] = multiplyAdd(block[c], block[d])
		block[b] = (block[b] ^ block[c]).rotatedRight(by: 63)
	}

	private static func multiplyAdd(
		_ x: UInt64,
		_ y: UInt64
	) -> UInt64 {
		x &+ y &+ 2 &* (x & 0xffff_ffff) &* (y & 0xffff_ffff)
	}
}

extension [UInt8] {
	fileprivate mutating func append(word: Int) {
		let value = UInt32(word)
		for index in 0..<4 { append(UInt8(truncatingIfNeeded: value >> UInt32(index * 8))) }
	}
}
