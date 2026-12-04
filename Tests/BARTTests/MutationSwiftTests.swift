// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Bits
import Compatibility
import Synchronization
import Testing

@Suite("BART mutation and traversal Swift behavior")
struct MutationSwiftTests {
	@Test func everyLengthAndRemovalOrder() {
		for address in [IPAddress.ip("173.91.207.255"), IPAddress.ip("abcd:1234:5678:9abc:def0:1234:5678:ffff")] {
			let width = address.byteCount * 8
			for order in 0..<3 {
				var table = SimpleTable<Int>()
				var remaining = Array(0...width)
				for length in remaining { table.insert(IPPrefix(address, length: UInt8(length)), length) }
				let lengths =
					order == 0
					? remaining
					: order == 1
						? remaining.reversed().map(\.self)
						: remaining.map { $0 * 17 % (width + 1) }
				for length in lengths {
					var actual: [Int] = []
					table.forEachMatch(address) { actual.append($0) }
					#expect(actual == remaining.sorted(by: >))
					#expect(table.remove(IPPrefix(address, length: UInt8(length))) == length)
					#expect(table.remove(IPPrefix(address, length: UInt8(length))) == nil)
					remaining.removeAll { $0 == length }
					#expect(table.count == remaining.count)
					#expect(table.lookup(address) == remaining.max())
					for survivor in remaining {
						#expect(
							table.lookupPrefixExact(IPPrefix(address, length: UInt8(survivor)).truncated)
								== survivor
						)
					}
				}
				#expect(table.root.isEmpty == true)
			}
		}
	}

	@Test func allChildSlotsCompressAndReinsert() {
		var table = SimpleTable<Int>()
		for i in 0..<256 {
			let octet = UInt8(i)
			table.insert(IPPrefix(.v4([octet, 17, 0, 0]), length: 16), i)
			table.insert(IPPrefix(.v4([octet, 18, 0, 0]), length: 15), i + 1000)
		}
		for i in 0..<256 {
			let octet = UInt8(i * 73 & 255)
			#expect(table.remove(IPPrefix(.v4([octet, 17, 255, 255]), length: 16)) == Int(octet))
			#expect(table.lookup(.v4([octet, 17, 1, 2])) == nil)
			#expect(table.lookup(.v4([octet, 19, 1, 2])) == Int(octet) + 1000)
		}
		#expect(table.root.routeShape() == [0, 256, 0])
		for i in 0..<256 {
			let prefix = IPPrefix(.v4([UInt8(i), 18, 0, 0]), length: 15)
			#expect(table.remove(prefix) == i + 1000)
			#expect(table.insert(prefix, i) == nil)
			#expect(table.remove(prefix) == i)
		}
		#expect(table.root.isEmpty == true)
	}

	@Test func mismatchesDoNotMutateAndCallbackRunsOnce() {
		var table = Table<Int>()
		table.insert(IPPrefix.pfx("10.1.0.0/16"), 16)
		for text in ["10.2.0.0/16", "10.0.0.0/8", "11.0.0.0/8", "::/0"] {
			#expect(table.remove(IPPrefix.pfx(text)) == nil)
			var calls = 0
			table.modify(IPPrefix.pfx(text)) { entry in
				calls += 1
				switch entry {
				case .some: Issue.record("unexpected match")
				case .none: break
				}
				return .remove
			}
			#expect(calls == 1)
			#expect(table.count == 1)
		}
		table.insert(IPPrefix.pfx("::/0"), 6)
		table.insert(IPPrefix.pfx("0.0.0.0/0"), 4)
		#expect(table.remove(IPPrefix.pfx("::/0")) == 6)
		#expect(table.count4 == 2)
		#expect(table.count6 == 0)
		table.clear()
		table.clear()
		#expect(table.count == 0)
		var calls = 0
		table.forEachMatch(IPAddress.ip("10.1.1.1")) { _ in calls += 1 }
		#expect(calls == 0)
		table.insert(IPPrefix.pfx("10.1.0.0/16"), 99)
		#expect(table.lookup(IPAddress.ip("10.1.1.1")) == 99)
	}

	@Test func mixedFamilyLeafExpansionCountsActualReplacement() {
		var table = SimpleTable<Int>()
		table.insert(IPPrefix.pfx("8.0.0.0/16"), 1)
		let previous = table.modify(IPPrefix.pfx("0800::/16")) { entry in
			switch entry {
			case .some: Issue.record("different-family leaf should not match")
			case .none: break
			}
			return .insert(2)
		}
		#expect(previous == 1)
		#expect(table.count == 1)
		#expect(table.remove(IPPrefix.pfx("8.0.0.0/16")) == 2)
		#expect(table.count == 0)
	}

	@Test func mixedStackMutationExhaustion() {
		var table = SimpleTable<Int>()
		table.insert(IPPrefix.pfx("::/40"), 40)
		table.insert(IPPrefix.pfx("::1/128"), 128)
		let prefix = IPPrefix.pfx("0.0.0.0/32")
		#expect(table.remove(prefix) == nil)
		var calls = 0
		let previous = table.modify(prefix) { _ in
			calls += 1
			return .insert(32)
		}
		#expect(previous == nil)
		#expect(calls == 0)
		#expect(table.count == 2)
	}

	@Test func noncopyableOwnershipAcrossCompressionAndClear() {
		let drops = RouteDrops()
		do {
			var table = Table<TrackedRoute>()
			table.insert(IPPrefix.pfx("2001:db8::1/128"), TrackedRoute(id: 1, drops: drops))
			table.insert(IPPrefix.pfx("2001:db8::2/128"), TrackedRoute(id: 2, drops: drops))
			table.insert(IPPrefix.pfx("2001:db8::/32"), TrackedRoute(id: 3, drops: drops))
			var visited: [Int] = []
			table.forEachMatch(IPAddress.ip("2001:db8::1")) { visited.append($0.id) }
			#expect(visited == [1, 3])
			table.modify(IPPrefix.pfx("2001:db8::1/128")) { entry in
				if var entry = consume entry { entry.value.counter += 1 }
				return .noop
			}
			#expect(table.withLookup(IPAddress.ip("2001:db8::1")) { $0.counter } == 1)
			do {
				let removed = table.remove(IPPrefix.pfx("2001:db8::2/128"))
				let removedID = MutationSwiftTests.trackedID(removed)
				#expect(removedID == 2)
				#expect(drops.ids.withLock { $0 } == [])
			}
			#expect(drops.ids.withLock { $0 } == [2])
			do {
				let replaced = table.modify(IPPrefix.pfx("2001:db8::1/128")) { entry in
					let entryID = entry?.value.id
					#expect(entryID == 1)
					return .insert(TrackedRoute(id: 4, drops: drops))
				}
				let replacedID = MutationSwiftTests.trackedID(replaced)
				#expect(replacedID == 1)
			}
			table.remove(IPPrefix.pfx("2001:db8::/32"))
			#expect(table.count == 1)
			#expect(table.withLookup(IPAddress.ip("2001:db8::1")) { $0.id } == 4)
			table.clear()
			#expect(drops.ids.withLock { $0.sorted() } == [1, 2, 3, 4])
		}
		#expect(drops.ids.withLock { $0.sorted() } == [1, 2, 3, 4])
	}

	@Test func optionalPayloadAndTypedEarlyExit() {
		enum Stop: Error { case done }
		var table = Table<Int?>()
		table.insert(IPPrefix.pfx("0.0.0.0/0"), nil)
		table.insert(IPPrefix.pfx("10.0.0.0/8"), nil)
		var calls = 0
		do {
			try table.forEachMatch(IPAddress.ip("10.1.2.3")) { _ throws(Stop) in
				calls += 1
				throw .done
			}
			Issue.record("expected early exit")
		} catch {
			#expect(error == .done)
		}
		#expect(calls == 1)
		let removed = table.remove(IPPrefix.pfx("10.0.0.0/8"))
		#expect(removed != nil)
		#expect(removed! == nil)
		#expect(table.count == 1)
		table.modify(IPPrefix.pfx("0.0.0.0/0")) { entry in
			if var entry = consume entry { entry.value = 7 }
			return .noop
		}
		#expect(table.lookup(IPAddress.ip("10.1.2.3"))! == 7)
		table.modify(IPPrefix.pfx("0.0.0.0/0")) { _ in .remove }
		#expect(table.count == 0)
	}

	@Test func descendantPathsAndTypedExit() {
		enum Stop: Error { case done }
		var table = SimpleTable<UniqueBox<Int>>()
		table.insert(IPPrefix.pfx("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"), UniqueBox(1))
		table.insert(IPPrefix.pfx("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"), UniqueBox(2))
		var longest = 0
		var visits = 0
		table.root.forEachDescendant { path, _ in
			longest = max(longest, path.count)
			visits += 1
		}
		#expect(longest == 16)
		#expect(visits == 17)
		var calls = 0
		do {
			try table.root.forEachDescendant { _, _ throws(Stop) in
				calls += 1
				throw .done
			}
			Issue.record("expected early exit")
		} catch {
			#expect(error == .done)
		}
		#expect(calls == 1)
		#expect(table.count == 2)
	}
}

private struct TrackedRoute: ~Copyable {
	let id: Int
	let drops: RouteDrops
	var counter = 0

	deinit {
		drops.ids.withLock { $0.append(id) }
	}
}

private final class RouteDrops: Sendable {
	let ids = Mutex<[Int]>([])
}

extension MutationSwiftTests {
	// This 6.4 standard library lacks Optional.ref; borrow without rebuilding it.
	fileprivate static func trackedID(_ route: borrowing TrackedRoute?) -> Int? {
		switch route {
		case .some(let value): return value.id
		case .none: return nil
		}
	}
}
