// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PacketFilter
import Synchronization
import Testing

@Suite("CheckingFilter Swift behavior")
struct CheckingFilterTests {
	private static let reports = Mutex(0)

	@Test("primary decision wins and both stores receive updates")
	func checks() {
		Self.reports.withLock { $0 = 0 }
		var primary = MapFilter()
		primary.insert("grant", rules: [MapFilterCases.defaultRule])
		let filter = CheckingFilter(primary: primary, checked: DropAllFilter()) { mismatch in
			#expect(mismatch.packet == MapFilterCases.packet)
			Self.reports.withLock { $0 += 1 }
		}
		#expect(filter.matchFor(MapFilterCases.packet) == "grant")
		#expect(filter.matches(MapFilterCases.packet) == true)
		#expect(Self.reports.withLock { $0 } == 2)
		var pair = CheckingFilter(primary: MapFilter(), checked: BartFilter()) { _ in
			Issue.record("unexpected disagreement")
		}
		pair.applyUpdate(packetFilter: [MapFilterCases.defaultRule])
		#expect(pair.matchFor(MapFilterCases.packet) == "base")
		pair.remove("base")
		#expect(pair.matches(MapFilterCases.packet) == false)
		pair.insert("again", rules: [MapFilterCases.defaultRule])
		pair.clear()
		#expect(pair.matches(MapFilterCases.packet) == false)
	}
}
