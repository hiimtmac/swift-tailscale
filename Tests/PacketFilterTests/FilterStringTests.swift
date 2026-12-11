// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import PacketFilter

@Suite("Filter string byte identity")
struct FilterStringTests {
	@Test("UTF-8 keys retain distinct spellings across storage boundaries", arguments: [0, 7, 8, 9, 15, 16, 17, 128])
	func byteIdentity(_ length: Int) {
		let prefix = String(repeating: "x", count: length)
		let values = [prefix, prefix + "a", prefix + "b", prefix + "é", prefix + "e\u{301}", prefix + "\0"]
		var keys: [FilterString: Int] = [:]
		for (index, value) in values.enumerated() { keys[FilterString(value)] = index }
		#expect(keys.count == values.count)
		for (index, value) in values.enumerated() {
			let reconstructed = String(decoding: Array(value.utf8), as: UTF8.self)
			#expect(keys[FilterString(reconstructed)] == index)
			for other in values {
				#expect((FilterString(value) == FilterString(other)) == value.utf8.elementsEqual(other.utf8))
			}
		}
	}
}
