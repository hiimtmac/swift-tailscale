// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// A read-only view of set-bit indices tied to one backing word span.
package struct SetBits: ~Escapable, Iterable {
	let words: Span<UInt64>
	let start: Int

	@_lifetime(copy words)
	init(
		words: Span<UInt64>,
		startingAt start: Int
	) {
		self.words = words
		self.start = start
	}

	@_lifetime(borrow self)
	package func makeBorrowingIterator() -> BorrowingIterator {
		BorrowingIterator(words: words, startingAt: start)
	}
}
