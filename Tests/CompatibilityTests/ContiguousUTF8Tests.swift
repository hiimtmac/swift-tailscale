// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing

@Suite struct ContiguousUTF8Tests {
	/// Empty, small (inline), large (heap) and non-ASCII strings.
	@Test(arguments: ["", "nodekey", String(repeating: "a", count: 100), "é-漢-🦊"])
	func bytesMatch(_ text: String) {
		let utf8 = ContiguousUTF8(text)
		let span = utf8.utf8Span.span
		#expect(span.count == text.utf8.count)
		for (index, byte) in text.utf8.enumerated() { #expect(span[index] == byte) }
	}
}
