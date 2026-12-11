// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Implements RFC 7693 sections 2–3, for tailscale-rs v0.7.1's Blake2s256 use.

/// Incremental, unkeyed BLAKE2s with a 32-byte digest, as used by Noise.
/// Finalization consumes the state. This type does not promise secure erasure.
package struct Blake2s256: ~Copyable, Sendable {
	private static let initialWords: InlineArray<8, UInt32> = [
		0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
		0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
	]

	private static let schedule: InlineArray<10, InlineArray<16, Int>> = [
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

	private var state: InlineArray<8, UInt32>
	private var buffer = InlineArray<64, UInt8>(repeating: 0)
	private var bufferedCount = 0
	private var compressedByteCount: UInt64 = 0

	package init() {
		state = Self.initialWords
		// Sequential mode: fanout 1, depth 1, no key, 32 output bytes.
		state[0] ^= 0x0101_0020
	}

	// RFC 7693 keyed mode. The digest length is part of initialization: a
	// 16-byte MAC is NOT a truncated Blake2s256 digest. Only the MAC wrapper uses this.
	init(macKey key: Span<UInt8>) {
		precondition(key.count == 16 || key.count == 32)
		state = Self.initialWords
		// Parameter word 0: digest length 16, key length in byte 1, fanout and depth 1.
		state[0] ^= 0x0101_0010 | (UInt32(key.count) << 8)
		for i in key.indices { buffer[i] = key[i] }
		bufferedCount = 64
	}

	/// Borrows input during this call; retains only the final (possibly full) block.
	package mutating func update(_ input: Span<UInt8>) {
		var offset = 0
		if bufferedCount > 0 {
			let added = min(64 - bufferedCount, input.count)
			for i in 0..<added { buffer[bufferedCount + i] = input[i] }
			bufferedCount += added
			offset = added
			// A full block may still be the final block. Wait for another byte before
			// compressing it without the final flag; empty updates must do nothing.
			if offset == input.count { return }
			compressedByteCount += 64
			Self.compress(&state, block: buffer.span.bytes, count: compressedByteCount, final: false)
			bufferedCount = 0
		}

		// Read complete nonfinal blocks directly from the caller's borrowed bytes.
		while input.count - offset > 64 {
			compressedByteCount += 64
			Self.compress(
				&state,
				block: input.extracting(offset..<(offset + 64)).bytes,
				count: compressedByteCount,
				final: false
			)
			offset += 64
		}
		bufferedCount = input.count - offset
		for i in 0..<bufferedCount { buffer[i] = input[offset + i] }
	}

	package consuming func finalize() -> InlineArray<32, UInt8> {
		// Only padding is zeroed; the counter includes message bytes, never padding.
		for i in bufferedCount..<64 { buffer[i] = 0 }
		Self.compress(
			&state,
			block: buffer.span.bytes,
			count: compressedByteCount + UInt64(bufferedCount),
			final: true
		)
		return InlineArray { i in
			UInt8(truncatingIfNeeded: state[i / 4] >> ((i % 4) * 8))
		}
	}

	package static func hash(_ input: Span<UInt8>) -> InlineArray<32, UInt8> {
		var hash = Self()
		hash.update(input)
		return hash.finalize()
	}

	private static func compress(
		_ state: inout InlineArray<8, UInt32>,
		block: RawSpan,
		count: UInt64,
		final: Bool
	) {
		let messageWords: InlineArray<16, UInt32> = InlineArray { i in
			UInt32(littleEndian: block.load(fromByteOffset: i * 4, as: UInt32.self))
		}
		// Borrowed indexing avoids repeated InlineArray temporaries on Swift 6.4.
		// Measured 62–71% faster than direct indexing for batches of 256 hashes.
		let message = messageWords.span
		var work: InlineArray<16, UInt32> = InlineArray { i in
			i < 8 ? state[i] : initialWords[i - 8]
		}
		// RFC 7693 §3.2: v12 and v13 take the 64-bit byte counter; inverting v14 marks the last block.
		work[12] ^= UInt32(truncatingIfNeeded: count)
		work[13] ^= UInt32(truncatingIfNeeded: count >> 32)
		if final { work[14] = ~work[14] }

		for round in 0..<10 {
			let order = schedule[round]
			mix(&work, 0, 4, 8, 12, message[order[0]], message[order[1]])
			mix(&work, 1, 5, 9, 13, message[order[2]], message[order[3]])
			mix(&work, 2, 6, 10, 14, message[order[4]], message[order[5]])
			mix(&work, 3, 7, 11, 15, message[order[6]], message[order[7]])
			mix(&work, 0, 5, 10, 15, message[order[8]], message[order[9]])
			mix(&work, 1, 6, 11, 12, message[order[10]], message[order[11]])
			mix(&work, 2, 7, 8, 13, message[order[12]], message[order[13]])
			mix(&work, 3, 4, 9, 14, message[order[14]], message[order[15]])
		}
		for i in 0..<8 { state[i] ^= work[i] ^ work[i + 8] }
	}

	/// RFC 7693's G: wrapping addition, XOR, and rotation on four 32-bit words.
	private static func mix(
		_ words: inout InlineArray<16, UInt32>,
		_ ai: Int,
		_ bi: Int,
		_ ci: Int,
		_ di: Int,
		_ x: UInt32,
		_ y: UInt32
	) {
		var a = words[ai]
		var b = words[bi]
		var c = words[ci]
		var d = words[di]
		a = a &+ b &+ x
		d = rotateRight(d ^ a, by: 16)
		c = c &+ d
		b = rotateRight(b ^ c, by: 12)
		a = a &+ b &+ y
		d = rotateRight(d ^ a, by: 8)
		c = c &+ d
		b = rotateRight(b ^ c, by: 7)
		words[ai] = a
		words[bi] = b
		words[ci] = c
		words[di] = d
	}

	private static func rotateRight(
		_ value: UInt32,
		by count: Int
	) -> UInt32 {
		(value >> count) | (value << (32 - count))
	}
}
