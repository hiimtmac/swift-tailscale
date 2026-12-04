// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

extension SetBits {
	package struct BorrowingIterator: ~Copyable, ~Escapable, BorrowingIteratorProtocol {
		private let words: Span<UInt64>
		private var wordIndex: Int
		private var remaining: UInt64
		private var output: InlineArray<1, Int> = [0]

		@_lifetime(copy words)
		init(
			words: Span<UInt64>,
			startingAt start: Int
		) {
			self.words = words
			wordIndex = start / 64
			remaining = wordIndex < words.count ? words[wordIndex] & (.max << (start % 64)) : 0
		}

		@_lifetime(&self)
		@_lifetime(self: copy self)
		package mutating func nextSpan(maxCount: Int) -> Span<Int> {
			precondition(maxCount >= 0)
			if maxCount == 0 { return output.span.extracting(first: 0) }
			while remaining == 0 {
				if wordIndex >= words.count { return output.span.extracting(first: 0) }
				wordIndex += 1
				if wordIndex == words.count { return output.span.extracting(first: 0) }
				remaining = words[wordIndex]
			}
			output[0] = wordIndex * 64 + remaining.trailingZeroBitCount
			remaining &= remaining - 1
			return output.span
		}

		/// The next set bit, for `while let` loops; borrowing `for`-`in` needs the
		/// compiler-known `Swift.Iterable`, which Apple 26 lacks.
		@_lifetime(self: copy self)
		package mutating func next() -> Int? {
			while remaining == 0 {
				if wordIndex >= words.count { return nil }
				wordIndex += 1
				if wordIndex == words.count { return nil }
				remaining = words[wordIndex]
			}
			let bit = wordIndex * 64 + remaining.trailingZeroBitCount
			remaining &= remaining - 1
			return bit
		}
	}
}
