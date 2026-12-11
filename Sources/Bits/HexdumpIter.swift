// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility

/// Yields owned lines and stays exhausted after the source first ends.
package struct HexdumpIter<Source: BorrowingIteratorProtocol & ~Copyable & ~Escapable>:
	~Copyable, ~Escapable
where Source.Element == UInt8, Source.Failure == Never {
	private var source: Source
	private let letterCase: HexCase
	private var exhausted = false

	@_lifetime(copy source)
	package init(
		_ source: consuming Source,
		case letterCase: HexCase
	) {
		self.source = source
		self.letterCase = letterCase
	}

	@_lifetime(self: copy self)
	package mutating func next() -> HexdumpLine? {
		guard !exhausted else { return nil }
		var line = HexdumpLine()
		var byteIndex = 0
		while byteIndex < 16 {
			let bytes = source.nextSpan(maxCount: 1)
			if bytes.isEmpty {
				exhausted = true
				break
			}
			let byte = bytes[0]
			let hex = letterCase.bytes(for: byte)
			// Three columns per byte; the second eight-byte group starts two columns later.
			let hexIndex = 3 * byteIndex + (byteIndex < 8 ? 0 : 2)
			line.storage[hexIndex] = hex[0]
			line.storage[hexIndex + 1] = hex[1]
			line.storage[52 + byteIndex] = HexdumpLine.asciiByte(for: byte)
			byteIndex += 1
		}
		guard byteIndex > 0 else { return nil }
		line.storage[52 + byteIndex] = 0x0A
		line.length = 53 + byteIndex
		return line
	}
}
