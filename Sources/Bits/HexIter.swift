// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility

/// Incrementally formats a borrowed byte iterator without constructing strings.
package struct HexIter<Source: BorrowingIteratorProtocol & ~Copyable & ~Escapable>:
	~Copyable, ~Escapable
where Source.Element == UInt8, Source.Failure == Never {
	private var source: Source
	private let letterCase: HexCase

	@_lifetime(copy source)
	package init(
		_ source: consuming Source,
		case letterCase: HexCase
	) {
		self.source = source
		self.letterCase = letterCase
	}

	@_lifetime(self: copy self)
	package mutating func next() -> InlineArray<2, UInt8>? {
		let bytes = source.nextSpan(maxCount: 1)
		guard !bytes.isEmpty else { return nil }
		return letterCase.bytes(for: bytes[0])
	}
}
