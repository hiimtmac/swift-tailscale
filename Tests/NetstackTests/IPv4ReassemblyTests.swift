// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from smoltcp 0.14.0 src/iface/fragmentation.rs (PacketAssemblerSet tests),
// plus N9 regressions. Behavior: Sources/Netstack/Netstack.docc/IPInterface.md, N9.
import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("smoltcp::iface::fragmentation::tests (N9 slot table)")
struct IPv4ReassemblySetTests {
	@Test("packet_assembler_set")
	func set() {
		var reassembly = IPv4Reassembly()
		#expect(reassembly.slot(for: Self.key(1), now: .zero) == 0)
		#expect(reassembly.activeCount == 1)
	}

	@Test("packet_assembler_set_full: N9 replaces the oldest instead of failing")
	func setFull() {
		var reassembly = IPv4Reassembly()
		for index in 0..<IPv4Reassembly.slotCount {
			// Distinct sources keep the per-source share out of this test.
			_ = reassembly.slot(for: Self.key(UInt16(index), source: UInt8(index + 2)), now: .seconds(index))
		}
		#expect(reassembly.activeCount == IPv4Reassembly.slotCount)
		#expect(reassembly.slot(for: Self.key(99, source: 200), now: .seconds(8)) == 0)
		#expect(reassembly.activeCount == IPv4Reassembly.slotCount)
		// The replaced datagram starts over in the next-oldest slot.
		#expect(reassembly.slot(for: Self.key(0, source: 2), now: .seconds(9)) == 1)
	}

	@Test("packet_assembler_set_assembling_many")
	func assemblingMany() throws {
		var reassembly = IPv4Reassembly()
		for id: UInt16 in [0, 0, 1, 2] {
			let slot = reassembly.slot(for: Self.key(id), now: .zero)
			#expect(reassembly.completedBytes(slot) == nil)
			try reassembly.setTotalSize(slot, 0)
			#expect(reassembly.completedBytes(slot) == [])
			reassembly.finish(slot)
		}
		let key = Self.key(2)
		var slot = reassembly.slot(for: key, now: .zero)
		try reassembly.setTotalSize(slot, 2)
		reassembly.add(slot, [0].span, at: 0)
		#expect(reassembly.completedBytes(slot) == nil)
		slot = reassembly.slot(for: key, now: .zero)
		reassembly.add(slot, [1].span, at: 1)
		#expect(reassembly.completedBytes(slot) == [0, 1])
		reassembly.finish(slot)
		#expect(reassembly.activeCount == 0)
	}

	private static func key(
		_ identification: UInt16,
		source: UInt8 = 2
	) -> IPv4FragmentKey {
		IPv4FragmentKey(
			source: .v4([127, 0, 0, source]),
			destination: .v4([127, 0, 0, 1]),
			identification: identification,
			protocolNumber: 99
		)
	}
}

@Suite("IPv4 reassembly slots (N9)")
struct IPv4ReassemblyTests {
	@Test("A stale partial datagram no longer blocks later fragmented traffic")
	func stalePartial() throws {
		var harness = try FragmentHarness()
		try harness.send(source: 2, identification: 1, offset: 0, more: true, count: 24)
		try harness.send(source: 3, identification: 7, offset: 0, more: true, count: 24)
		try harness.send(source: 3, identification: 7, offset: 24, more: false, count: 6)
		#expect(try harness.delivered() == [FragmentDelivery(source: 3, length: 30)])
	}

	@Test("Interleaved datagrams reassemble independently")
	func interleaved() throws {
		var harness = try FragmentHarness()
		try harness.send(source: 2, identification: 1, offset: 0, more: true, count: 24)
		try harness.send(source: 3, identification: 1, offset: 0, more: true, count: 16)
		try harness.send(source: 2, identification: 1, offset: 24, more: false, count: 6)
		try harness.send(source: 3, identification: 1, offset: 16, more: false, count: 4)
		#expect(
			try harness.delivered() == [
				FragmentDelivery(source: 2, length: 30), FragmentDelivery(source: 3, length: 20),
			]
		)
	}

	@Test("A full table replaces its oldest datagram")
	func oldestReplacement() throws {
		var harness = try FragmentHarness()
		for source: UInt8 in 2...9 {
			try harness.send(
				source: source,
				identification: 1,
				offset: 0,
				more: true,
				count: 24,
				at: .seconds(Int(source) - 2)
			)
		}
		try harness.send(source: 10, identification: 1, offset: 0, more: true, count: 24, at: .seconds(8))
		try harness.send(source: 3, identification: 1, offset: 24, more: false, count: 6, at: .seconds(9))
		try harness.send(source: 2, identification: 1, offset: 24, more: false, count: 6, at: .seconds(10))
		#expect(try harness.delivered() == [FragmentDelivery(source: 3, length: 30)])
		#expect(harness.interface.fragmentReassemblyCount == IPv4Reassembly.slotCount)
	}

	@Test("One source cannot hold more than its share")
	func perSourceShare() throws {
		var harness = try FragmentHarness()
		try harness.send(source: 9, identification: 100, offset: 0, more: true, count: 24)
		for id: UInt16 in 1...6 {
			try harness.send(source: 2, identification: id, offset: 0, more: true, count: 24, at: .seconds(Int(id)))
		}
		#expect(harness.interface.fragmentReassemblyCount == 1 + IPv4Reassembly.slotsPerSource)
		try harness.send(source: 9, identification: 100, offset: 24, more: false, count: 6, at: .seconds(7))
		try harness.send(source: 2, identification: 6, offset: 24, more: false, count: 6, at: .seconds(7))
		// Identification 5 replaced 1, so its final fragment starts a new datagram.
		try harness.send(source: 2, identification: 1, offset: 24, more: false, count: 6, at: .seconds(7))
		#expect(
			try harness.delivered() == [
				FragmentDelivery(source: 9, length: 30), FragmentDelivery(source: 2, length: 30),
			]
		)
	}

	@Test("Datagrams expire strictly more than 30 seconds after their first fragment")
	func timeout() throws {
		var harness = try FragmentHarness()
		try harness.send(source: 2, identification: 1, offset: 0, more: true, count: 24)
		try harness.send(source: 2, identification: 1, offset: 24, more: false, count: 6, at: .seconds(30))
		try harness.send(source: 2, identification: 2, offset: 0, more: true, count: 24, at: .seconds(30))
		// Later fragments do not refresh the deadline.
		try harness.send(source: 2, identification: 2, offset: 8, more: true, count: 8, at: .seconds(45))
		try harness.send(
			source: 2,
			identification: 2,
			offset: 24,
			more: false,
			count: 6,
			at: .seconds(60) + .microseconds(1)
		)
		#expect(try harness.delivered() == [FragmentDelivery(source: 2, length: 30)])
		#expect(harness.interface.fragmentReassemblyCount == 1)
	}

	@Test("Fragments past the largest IPv4 datagram claim no slot", arguments: [11, 12])
	func sizeLimit(_ count: Int) throws {
		var harness = try FragmentHarness()
		try harness.send(source: 2, identification: 1, offset: 65_504, more: false, count: count)
		// The raw socket's 4 KiB ring cannot hold a maximum-size datagram, so
		// observe slot claims rather than delivery.
		#expect(harness.interface.fragmentReassemblyCount == (count == 11 ? 1 : 0))
	}

	@Test("Completion keeps byte storage; replacement and expiry release it")
	func storageLifetime() throws {
		var harness = try FragmentHarness()
		try harness.send(source: 2, identification: 1, offset: 0, more: true, count: 24)
		try harness.send(source: 2, identification: 1, offset: 24, more: false, count: 6)
		#expect(harness.interface.reassembly.storageCapacity(0) >= 30)
		try harness.send(source: 2, identification: 2, offset: 0, more: true, count: 1480, at: .seconds(1))
		#expect(harness.interface.reassembly.storageCapacity(0) >= 1480)
		harness.interface.expireFragments(at: .seconds(31) + .microseconds(1))
		#expect(harness.interface.reassembly.storageCapacity(0) == 0)
		#expect(harness.interface.fragmentReassemblyCount == 0)
	}
}

extension IPv4Reassembly {
	mutating func completedBytes(_ slot: Int) -> [UInt8]? {
		var assembler = takeAssembler(slot)
		let bytes = assembler.completedBytes()
		restore(assembler, at: slot)
		return bytes
	}

	mutating func setTotalSize(
		_ slot: Int,
		_ size: Int
	) throws(FragmentError) {
		var assembler = takeAssembler(slot)
		do {
			try assembler.setTotalSize(size)
		} catch {
			restore(assembler, at: slot)
			throw error
		}
		restore(assembler, at: slot)
	}

	mutating func add(
		_ slot: Int,
		_ bytes: Span<UInt8>,
		at offset: Int
	) {
		var assembler = takeAssembler(slot)
		assembler.add(bytes, at: offset)
		restore(assembler, at: slot)
	}
}

struct FragmentDelivery: Equatable {
	let source: UInt8
	let length: Int
}

/// A host at 127.0.0.1 whose raw protocol-99 socket observes reassembled datagrams.
private struct FragmentHarness: ~Copyable {
	var interface: StackInterface
	let raw: Int

	init() throws {
		var interface = StackInterface(configuration: .init())
		try interface.setAddresses([.v4([127, 0, 0, 1])])
		raw = interface.openRaw(ipv4: true, protocolNumber: 99)
		self.interface = interface
	}

	mutating func send(
		source: UInt8,
		identification: UInt16,
		offset: Int,
		more: Bool,
		count: Int,
		at now: Duration = .zero
	) throws {
		let packet = try Packet.ipv4Fragment(
			source: source,
			identification: identification,
			offset: offset,
			more: more,
			count: count
		)
		let replyCount = interface.process(packet, now: now).count
		#expect(replyCount == 0)
	}

	/// Sources and payload lengths the raw socket received, in order.
	mutating func delivered() throws -> [FragmentDelivery] {
		var result: [FragmentDelivery] = []
		while let packet = try interface.receiveRaw(raw) {
			let bytes = packet.bytes
			result.append(FragmentDelivery(source: bytes[15], length: bytes.count - 20))
		}
		return result
	}
}

extension Packet {
	/// An IPv4 protocol-99 fragment from 127.0.0.`source` to 127.0.0.1; `offset` is in bytes.
	static func ipv4Fragment(
		source: UInt8,
		identification: UInt16,
		offset: Int,
		more: Bool,
		count: Int
	) throws -> Packet {
		var header = IPv4Header(source: [127, 0, 0, source], destination: [127, 0, 0, 1])
		header.identification = identification
		header.dontFragment = false
		header.moreFragments = more
		header.fragmentOffset = UInt16(offset / 8)
		let builder = PacketBuilder(ip: .ipv4(header), transport: .raw(protocolNumber: 99))
		let payload = [UInt8](repeating: source, count: count)
		var bytes = UniqueArray<UInt8>(capacity: 20 + count)
		try bytes.edit { try builder.write(payload: payload.span, to: &$0) }
		return Packet(bytes.span)
	}
}
