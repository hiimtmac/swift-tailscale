// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Salsa20/20 and HSalsa20: https://cr.yp.to/snuffle/spec.pdf and
// https://cr.yp.to/snuffle/xsalsa-20081128.pdf. Only the 256-bit, 20-round form.

enum Salsa20 {
	/// HSalsa20 omits feed-forward and selects eight words from the permutation.
	static func derive(
		key: Span<UInt8>,
		input: Span<UInt8>,
		into output: inout InlineArray<32, UInt8>
	) {
		precondition(key.count == 32 && input.count == 16)
		var state = initial(key: key)
		defer { NaClScratch.clear(state.mutableSpan) }
		for i in 0..<4 {
			state[6 + i] = input.bytes.load(fromByteOffset: 4 * i, as: UInt32.self).littleEndian
		}
		permute(&state)
		let indices: InlineArray<8, Int> = [0, 5, 10, 15, 6, 7, 8, 9]
		for i in 0..<32 {
			output[i] = UInt8(truncatingIfNeeded: state[indices[i / 4]] >> (8 * (i % 4)))
		}
	}

	/// One 64-byte Salsa20 block. Counter and all indexing depend only on length.
	static func block(
		key: Span<UInt8>,
		nonce: Span<UInt8>,
		counter: UInt64,
		into output: inout InlineArray<64, UInt8>
	) {
		var initial = state(key: key, nonce: nonce)
		defer { NaClScratch.clear(initial.mutableSpan) }
		block(state: &initial, counter: counter, into: &output)
	}

	/// A message owns this prepared state and clears it at the end of the scope.
	/// Reusing it avoids loading the same key/nonce for every 64-byte block.
	static func state(
		key: Span<UInt8>,
		nonce: Span<UInt8>
	) -> InlineArray<16, UInt32> {
		precondition(key.count == 32 && nonce.count == 8)
		var initial = initial(key: key)
		initial[6] = nonce.bytes.load(fromByteOffset: 0, as: UInt32.self).littleEndian
		initial[7] = nonce.bytes.load(fromByteOffset: 4, as: UInt32.self).littleEndian
		return initial
	}

	static func block(
		state initial: inout InlineArray<16, UInt32>,
		counter: UInt64,
		into output: inout InlineArray<64, UInt8>
	) {
		initial[8] = UInt32(truncatingIfNeeded: counter)
		initial[9] = UInt32(truncatingIfNeeded: counter >> 32)
		var state = initial
		defer { NaClScratch.clear(state.mutableSpan) }
		permute(&state)
		for i in 0..<16 { state[i] &+= initial[i] }
		for i in 0..<64 {
			output[i] = UInt8(truncatingIfNeeded: state[i / 4] >> (8 * (i % 4)))
		}
	}

	private static func initial(key: Span<UInt8>) -> InlineArray<16, UInt32> {
		var state = InlineArray<16, UInt32>(repeating: 0)
		// "expand 32-byte k" as little-endian words.
		state[0] = 0x6170_7865
		state[5] = 0x3320_646e
		state[10] = 0x7962_2d32
		state[15] = 0x6b20_6574
		for i in 0..<4 {
			state[1 + i] = key.bytes.load(fromByteOffset: 4 * i, as: UInt32.self).littleEndian
			state[11 + i] = key.bytes.load(fromByteOffset: 16 + 4 * i, as: UInt32.self).littleEndian
		}
		return state
	}

	private static func permute(_ state: inout InlineArray<16, UInt32>) {
		for _ in 0..<10 {
			quarterRound(&state, 0, 4, 8, 12)
			quarterRound(&state, 5, 9, 13, 1)
			quarterRound(&state, 10, 14, 2, 6)
			quarterRound(&state, 15, 3, 7, 11)
			quarterRound(&state, 0, 1, 2, 3)
			quarterRound(&state, 5, 6, 7, 4)
			quarterRound(&state, 10, 11, 8, 9)
			quarterRound(&state, 15, 12, 13, 14)
		}
	}

	private static func quarterRound(
		_ state: inout InlineArray<16, UInt32>,
		_ ai: Int,
		_ bi: Int,
		_ ci: Int,
		_ di: Int
	) {
		var a = state[ai]
		var b = state[bi]
		var c = state[ci]
		var d = state[di]
		b ^= rotate(a &+ d, 7)
		c ^= rotate(b &+ a, 9)
		d ^= rotate(c &+ b, 13)
		a ^= rotate(d &+ c, 18)
		state[ai] = a
		state[bi] = b
		state[ci] = c
		state[di] = d
	}

	private static func rotate(
		_ x: UInt32,
		_ n: Int
	) -> UInt32 {
		(x << n) | (x >> (32 - n))
	}
}
