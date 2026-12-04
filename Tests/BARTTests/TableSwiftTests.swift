// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing

@Suite("BART table Swift behavior")
struct TableSwiftTests {
	@Test func stacksAndReplacement() {
		var table = Table<Int>()
		for (prefix, value) in [("0.0.0.0/0", 4), ("::/0", 6), ("8.0.0.0/8", 8), ("0800::/8", 80)] {
			#expect(table.insert(IPPrefix.pfx(prefix), value) == nil)
		}
		#expect(table.count4 == 2)
		#expect(table.count6 == 2)
		#expect(table.lookup(IPAddress.ip("1.2.3.4")) == 4)
		#expect(table.lookup(IPAddress.ip("2001:db8::1")) == 6)
		#expect(table.lookup(IPAddress.ip("8.1.2.3")) == 8)
		#expect(table.lookup(IPAddress.ip("0801::")) == 80)
		#expect(table.insert(IPPrefix.pfx("8.0.0.0/8"), 9) == 8)
		#expect(table.count == 4)
		var simple = SimpleTable<Int>()
		simple.insert(IPPrefix.pfx("8.0.0.0/8"), 1)
		#expect(simple.insert(IPPrefix.pfx("0800::/8"), 2) == 1)
		#expect(simple.lookup(IPAddress.ip("8.1.2.3")) == 2)
		#expect(simple.count == 1)
	}

	@Test func everyPrefixLengthAndInsertionOrder() {
		for address in [IPAddress.ip("173.91.207.255"), IPAddress.ip("abcd:1234:5678:9abc:def0:1234:5678:ffff")] {
			let width = address.byteCount * 8
			for descending in [false, true] {
				var table = Table<Int>()
				let lengths = descending ? Array((0...width).reversed()) : Array(0...width)
				for length in lengths {
					let prefix = IPPrefix(address, length: UInt8(length))
					#expect(table.insert(prefix, length) == nil)
					#expect(table.lookup(address) == (descending ? width : length))
					#expect(table.lookupPrefixExact(prefix.truncated) == length)
				}
				#expect(table.count == width + 1)
				for length in 0...width {
					let prefix = IPPrefix(address, length: UInt8(length)).truncated
					#expect(table.lookupPrefixExact(prefix) == length)
					#expect(table.lookupPrefix(prefix) == length)
					#expect(table.insert(prefix, length + 1000) == length)
				}
				#expect(table.count == width + 1)
			}
		}
	}

	@Test func compressedLeafMissFallsBack() {
		var table = Table<Int>()
		#expect(table.lookup(IPAddress.ip("10.1.2.3")) == nil)
		#expect(table.contains(IPAddress.ip("::")) == false)
		table.insert(IPPrefix.pfx("0.0.0.0/0"), 0)
		table.insert(IPPrefix.pfx("10.0.0.0/8"), 8)
		table.insert(IPPrefix.pfx("10.1.0.0/16"), 16)
		table.insert(IPPrefix.pfx("10.1.2.3/32"), 32)
		for (address, expected) in [
			("11.0.0.0", 0), ("10.2.0.0", 8), ("10.1.2.4", 16), ("10.1.2.3", 32),
		] {
			#expect(table.lookup(IPAddress.ip(address)) == expected)
			#expect(table.contains(IPAddress.ip(address)) == true)
		}
		#expect(table.lookupPrefixExact(IPPrefix.pfx("10.1.2.0/24")) == nil)
	}

	@Test func allChildSlotsAndIndependentAddressOracle() {
		var table = Table<Int>()
		for i in 0..<256 {
			let octet = UInt8(truncatingIfNeeded: i * 73)
			table.insert(IPPrefix(.v4([octet, 17, 0, 0]), length: 16), Int(octet))
			table.insert(IPPrefix(.v4([octet, 18, 0, 0]), length: 15), 1000 + Int(octet))
		}
		for a in 0..<256 {
			for b in 0..<256 {
				let address = IPAddress.v4([UInt8(a), UInt8(b), 123, 255])
				let expected = b == 17 ? a : (b == 18 || b == 19 ? a + 1000 : nil)
				#expect(table.lookup(address) == expected)
				#expect(table.contains(address) == (expected != nil))
			}
		}
	}

	@Test func pinnedRustPrefixLookupQuirks() {
		var table = Table<Int>()
		table.insert(IPPrefix.pfx("10.1.0.0/16"), 16)
		// Rust's leaf arm shadows the query: both unrelated and shorter queries
		// return the leaf if their first octet leads to it.
		#expect(table.lookupPrefix(IPPrefix.pfx("10.2.0.0/16")) == 16)
		#expect(table.lookupPrefix(IPPrefix.pfx("10.0.0.0/8")) == 16)
		// Exact leaf equality retains host bits, unlike insertion's truncation.
		let unmasked = IPPrefix(IPAddress.ip("10.1.2.3"), length: 16)
		#expect(table.lookupPrefixExact(unmasked) == nil)
		table.insert(IPPrefix.pfx("10.2.0.0/16"), 216)
		// Expansion changes /16 to a fringe; exact lookup now ignores host bits.
		#expect(table.lookupPrefixExact(unmasked) == 16)
		let match = table.lookupPrefixLPM(IPPrefix.pfx("10.1.2.3/32"))
		#expect(match?.prefix == unmasked)
		#expect(match?.value == 16)
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test(.disabled("Exit tests are unavailable on this platform"))
		func mixedStackExactExhaustionMatchesRust() {}
	#else
		@Test func mixedStackExactExhaustionMatchesRust() async {
			await #expect(processExitsWith: .failure) {
				var table = SimpleTable<Int>()
				table.insert(IPPrefix.pfx("::/40"), 40)
				table.insert(IPPrefix.pfx("::1/128"), 128)
				_ = table.lookupPrefixExact(IPPrefix.pfx("0.0.0.0/32"))
			}
			var table = Table<Int>()
			table.insert(IPPrefix.pfx("::/40"), 40)
			table.insert(IPPrefix.pfx("::1/128"), 128)
			#expect(table.lookupPrefixExact(IPPrefix.pfx("0.0.0.0/32")) == nil)
		}
	#endif

	@Test func borrowedNoncopyableValuesAndTypedErrors() {
		enum ReadError: Error { case stop }
		var table = Table<UniqueBox<Int>>()
		table.insert(IPPrefix.pfx("10.1.0.0/16"), UniqueBox(1))
		table.insert(IPPrefix.pfx("10.2.0.0/16"), UniqueBox(2))
		table.insert(IPPrefix.pfx("10.0.0.0/8"), UniqueBox(8))
		let previous = table.insert(IPPrefix.pfx("10.1.0.0/16"), UniqueBox(3))
		switch previous {
		case .some(let box): #expect(box.value == 1)
		case .none: Issue.record("missing previous owner")
		}
		#expect(table.withLookup(IPAddress.ip("10.1.2.3")) { $0.value } == 3)
		#expect(table.withPrefixExact(IPPrefix.pfx("10.2.0.0/16")) { $0.value } == 2)
		#expect(table.withPrefixLPM(IPPrefix.pfx("10.3.0.0/16")) { _, box in box.value } == 8)
		var calls = 0
		let missing: Void? = table.withLookup(IPAddress.ip("11.0.0.0")) { _ in calls += 1 }
		#expect(missing == nil)
		#expect(calls == 0)
		do {
			let _: Int? = try table.withLookup(IPAddress.ip("10.1.2.3")) { _ throws(ReadError) -> Int in
				calls += 1
				throw .stop
			}
			Issue.record("expected typed error")
		} catch {
			#expect(error == .stop)
		}
		#expect(calls == 1)
		#expect(table.withLookup(IPAddress.ip("10.1.2.3")) { $0.value } == 3)
	}

	@Test func deepestMatchCallsOptionalReturningBodyOnce() {
		var table = Table<UniqueBox<Int>>()
		for (prefix, value) in [
			("::/0", 0), ("2001:db8::/32", 32), ("2001:db8::1/128", 128),
			("2001:db8::2/128", 129),
		] {
			table.insert(IPPrefix.pfx(prefix), UniqueBox(value))
		}
		for (address, expected) in [
			("2001:db8::1", 128), ("2001:db8::2", 129), ("2001:db8::3", 32),
			("2001:db9::1", 0),
		] {
			var calls = 0
			let result: Int?? = table.withLookup(IPAddress.ip(address)) { value -> Int? in
				calls += 1
				#expect(value.value == expected)
				return nil
			}
			#expect(calls == 1)
			#expect(result != nil)
			#expect(result! == nil)
		}
	}

	@Test func optionalPayloadStillCountsAsRoute() {
		var table = Table<Int?>()
		table.insert(IPPrefix.pfx("0.0.0.0/0"), nil)
		table.insert(IPPrefix.pfx("10.0.0.0/8"), nil)
		#expect(table.count == 2)
		#expect(table.contains(IPAddress.ip("10.0.0.1")) == true)
		var calls = 0
		let value: Int?? = table.withLookup(IPAddress.ip("10.0.0.1")) { value in
			calls += 1
			return value
		}
		#expect(calls == 1)
		#expect(value != nil)
		table.insert(IPPrefix.pfx("10.0.0.0/8"), 8)
		#expect(table.count == 2)
	}

	@Test("Covering prefix lookup never returns a non-covering leaf (reference quirk P1)")
	func coveringPrefix() {
		var table = Table<Int>()
		table.insert(IPPrefix.pfx("10.1.0.0/16"), 16)
		// The reference-compatible lookup keeps the recorded leaf shadowing.
		#expect(table.lookupPrefixLPM(IPPrefix.pfx("10.2.0.0/16"))?.value == 16)
		#expect(table.lookupCoveringPrefix(IPPrefix.pfx("10.2.0.0/16")) == nil)
		#expect(table.lookupCoveringPrefix(IPPrefix.pfx("10.0.0.0/8")) == nil)
		#expect(table.lookupCoveringPrefix(IPPrefix.pfx("10.1.2.0/24"))?.value == 16)
		table.insert(IPPrefix.pfx("10.0.0.0/8"), 8)
		table.insert(IPPrefix.pfx("0.0.0.0/0"), 0)
		#expect(table.lookupCoveringPrefix(IPPrefix.pfx("10.2.0.0/16"))?.value == 8)
		#expect(table.lookupCoveringPrefix(IPPrefix.pfx("10.1.0.0/16"))?.value == 16)
		#expect(table.lookupCoveringPrefix(IPPrefix.pfx("11.0.0.0/8"))?.value == 0)
		var six = Table<Int>()
		six.insert(IPPrefix.pfx("fd7a:115c:a1e0::/48"), 48)
		#expect(six.lookupCoveringPrefix(IPPrefix.pfx("fd7a:115c:a1e1::/48")) == nil)
		#expect(six.lookupCoveringPrefix(IPPrefix.pfx("fd7a:115c:a1e0:1::/64"))?.value == 48)
	}
}
