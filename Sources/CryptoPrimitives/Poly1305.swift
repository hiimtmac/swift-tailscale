// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Five 26-bit limbs, UInt64 products.

enum Poly1305 {
	/// NaCl's unpadded message MAC, not AEAD's zero-padded AAD construction.
	/// The one-time key must never authenticate two different messages.
	static func authenticate(
		_ message: Span<UInt8>,
		key: Span<UInt8>
	) -> InlineArray<16, UInt8> {
		precondition(key.count == 32)
		var r = InlineArray<5, UInt64>(repeating: 0)
		var h = InlineArray<5, UInt64>(repeating: 0)
		// Reuse the fully overwritten product scratch across blocks. Its lifetime
		// matches the accumulator, and all words are cleared on leaving the MAC.
		var d = InlineArray<5, UInt64>(repeating: 0)
		defer {
			NaClScratch.clear(r.mutableSpan)
			NaClScratch.clear(h.mutableSpan)
			NaClScratch.clear(d.mutableSpan)
		}
		// RFC 8439 §2.5: clamp r while splitting it into 26-bit limbs.
		r[0] = load(key, 0) & 0x3ff_ffff
		r[1] = (load(key, 3) >> 2) & 0x3ff_ff03
		r[2] = (load(key, 6) >> 4) & 0x3ff_c0ff
		r[3] = (load(key, 9) >> 6) & 0x3f0_3fff
		r[4] = (load(key, 12) >> 8) & 0x00f_ffff
		var offset = 0
		while message.count - offset >= 16 {
			absorb(
				message.extracting(offset..<(offset + 16)),
				highBit: 1 << 24,
				r: r.span,
				h: &h,
				d: &d
			)
			offset += 16
		}
		if offset < message.count {
			var last = InlineArray<16, UInt8>(repeating: 0)
			defer { NaClScratch.clear(last.mutableSpan) }
			let count = message.count - offset
			for i in 0..<count { last[i] = message[offset + i] }
			last[count] = 1
			absorb(last.span, highBit: 0, r: r.span, h: &h, d: &d)
		}
		return finish(&h, pad: key.extracting(16...))
	}

	private static func load(
		_ bytes: Span<UInt8>,
		_ offset: Int
	) -> UInt64 {
		UInt64(bytes.bytes.load(fromByteOffset: offset, as: UInt32.self).littleEndian)
	}

	private static func absorb(
		_ block: Span<UInt8>,
		highBit: UInt64,
		r: Span<UInt64>,
		h: inout InlineArray<5, UInt64>,
		d: inout InlineArray<5, UInt64>
	) {
		h[0] &+= load(block, 0) & 0x3ff_ffff
		h[1] &+= (load(block, 3) >> 2) & 0x3ff_ffff
		h[2] &+= (load(block, 6) >> 4) & 0x3ff_ffff
		h[3] &+= (load(block, 9) >> 6) & 0x3ff_ffff
		h[4] &+= (load(block, 12) >> 8) | highBit
		// Each product sum is below 2^57. Wrapping arithmetic prevents the
		// insertion of secret-dependent overflow traps; the limb bounds suffice.
		d[0] =
			h[0] &* r[0] &+ h[1] &* (r[4] &* 5) &+ h[2] &* (r[3] &* 5)
			&+ h[3] &* (r[2] &* 5) &+ h[4] &* (r[1] &* 5)
		d[1] =
			h[0] &* r[1] &+ h[1] &* r[0] &+ h[2] &* (r[4] &* 5)
			&+ h[3] &* (r[3] &* 5) &+ h[4] &* (r[2] &* 5)
		d[2] =
			h[0] &* r[2] &+ h[1] &* r[1] &+ h[2] &* r[0]
			&+ h[3] &* (r[4] &* 5) &+ h[4] &* (r[3] &* 5)
		d[3] =
			h[0] &* r[3] &+ h[1] &* r[2] &+ h[2] &* r[1]
			&+ h[3] &* r[0] &+ h[4] &* (r[4] &* 5)
		d[4] =
			h[0] &* r[4] &+ h[1] &* r[3] &+ h[2] &* r[2]
			&+ h[3] &* r[1] &+ h[4] &* r[0]
		for i in 0..<4 {
			h[i] = d[i] & 0x3ff_ffff
			d[i + 1] &+= d[i] >> 26
		}
		h[4] = d[4] & 0x3ff_ffff
		// 2^130 ≡ 5 (mod 2^130 - 5): fold the top limb's carry into limb 0.
		h[0] &+= (d[4] >> 26) &* 5
		h[1] &+= h[0] >> 26
		h[0] &= 0x3ff_ffff
	}

	private static func finish(
		_ h: inout InlineArray<5, UInt64>,
		pad: Span<UInt8>
	) -> InlineArray<16, UInt8> {
		for i in 1..<4 {
			h[i + 1] &+= h[i] >> 26
			h[i] &= 0x3ff_ffff
		}
		h[0] &+= (h[4] >> 26) &* 5
		h[4] &= 0x3ff_ffff
		h[1] &+= h[0] >> 26
		h[0] &= 0x3ff_ffff
		var g = InlineArray<5, UInt64>(repeating: 0)
		defer { NaClScratch.clear(g.mutableSpan) }
		// g = h + 5 - 2^130, that is h - p; it replaces h unless the subtraction underflows.
		g[0] = h[0] &+ 5
		for i in 1..<5 {
			g[i] = h[i] &+ (g[i - 1] >> 26)
			g[i - 1] &= 0x3ff_ffff
		}
		g[4] &-= 1 << 26
		// Underflow gives a high bit of one. Select without a secret branch.
		let mask = (g[4] >> 63) &- 1
		for i in 0..<5 { h[i] = (h[i] & ~mask) | (g[i] & mask) }
		var words = InlineArray<4, UInt64>(repeating: 0)
		defer { NaClScratch.clear(words.mutableSpan) }
		words[0] = (h[0] | (h[1] << 26)) & 0xffff_ffff
		words[1] = ((h[1] >> 6) | (h[2] << 20)) & 0xffff_ffff
		words[2] = ((h[2] >> 12) | (h[3] << 14)) & 0xffff_ffff
		words[3] = ((h[3] >> 18) | (h[4] << 8)) & 0xffff_ffff
		for i in 0..<4 {
			words[i] &+= load(pad, i * 4)
			if i > 0 { words[i] &+= words[i - 1] >> 32 }
		}
		return InlineArray { i in UInt8(truncatingIfNeeded: words[i / 4] >> (8 * (i % 4))) }
	}
}
