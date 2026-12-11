// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Departure from pinned Rust: Go is the wire authority.
// Match wireguard-go v0.0.0-20260904160635-24b5b6917431's receive cutoff and
// inclusive 8,128-counter look-back; Rust has a 192-counter window and no cutoff.
// Reference difference W2, described in `Sources/Tunnel/Tunnel.docc/TransportSessions.md`.

/// RFC 6479 replay tracking: an 8,192-bit ring, accepting up to 8,128 behind last.
/// One spare word lets advancement clear whole words instead of shifting bits.
/// Check before authentication; set only after authentication succeeds.
package struct ReplayWindow: Sendable {
	/// Inclusive count, not distance: last - 8,128 through last is 8,129 counters.
	package static let windowSize: UInt64 = 8129
	package static let counterLimit = UInt64.max - 8192
	private var last: UInt64 = 0
	private var blocks = InlineArray<128, UInt64>(repeating: 0)

	package init() {}

	/// Does not change replay history. Exclusive access lets Swift borrow the
	/// inline bitmap in place; read-only access copied it in the measured build.
	package mutating func check(_ counter: UInt64) -> Bool {
		if counter >= Self.counterLimit { return false }
		if counter > last { return true }
		if last - counter > Self.windowSize - 1 { return false }
		let words = blocks.mutableSpan
		// 128-word ring: counter bits 6...12 pick the word, bits 0...5 the bit.
		return words[Int((counter >> 6) & 127)] & (1 << (counter & 63)) == 0
	}

	package mutating func set(_ counter: UInt64) {
		precondition(check(counter), "Cannot mark an old, overlimit or previously accepted counter")
		if counter > last {
			let currentBlock = last >> 6
			let newBlock = counter >> 6
			if newBlock - currentBlock >= 128 {
				blocks = InlineArray(repeating: 0)
			} else {
				for block in currentBlock..<newBlock { blocks[Int((block + 1) & 127)] = 0 }
			}
			last = counter
		}
		blocks[Int((counter >> 6) & 127)] |= 1 << (counter & 63)
	}
}
