// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel

@testable import Dataplane

@Suite("Dataplane packet grouping")
struct PacketBatchesTests {
	@Test("Single destination promotion preserves grouping and packet order", arguments: [false, true])
	func promotion(_ firstIsBatch: Bool) {
		var grouped = PacketBatches<Int>()
		if firstIsBatch {
			grouped.append(packets([[1], [2]]), to: 7)
		} else {
			grouped.append(Packet([1].span), to: 7)
			grouped.append(Packet([2].span), to: 7)
		}
		grouped.append(Packet([3].span), to: 9)
		grouped.append(packets([[4], [5]]), to: 7)
		grouped.append(packets([]), to: 11)
		grouped.append(packets([[6]]), to: 9)
		let batches = grouped.batches
		#expect(batches.count == 3)
		#expect(batches[0].destination == 7)
		#expect(batches[1].destination == 9)
		#expect(batches[2].destination == 11)
		#expect(grouped.contents() == [7: [[1], [2], [4], [5]], 9: [[3], [6]], 11: []])
	}
}
