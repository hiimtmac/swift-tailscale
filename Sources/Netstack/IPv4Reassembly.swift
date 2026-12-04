// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// N9 replaces its single 60-second slot; see IPInterface.md#N9-IPv4-reassembly-slots.

import Compatibility

/// In-progress IPv4 datagrams keyed by source, destination, protocol and
/// identification (RFC 791 §2.3).
///
/// The first slot is inline, so an interface whose datagrams arrive one at a
/// time allocates only its byte storage, as before N9. The other seven live
/// out of line and are allocated together when a second datagram overlaps the
/// first. Swift 6.4.1 copies the whole `StackInterface` into a temporary for
/// several non-mutating calls on its per-segment TCP and runner paths; an
/// inline eight-slot table (about 1.3 KiB) made those copies slow TCP echo by
/// 5% and add runner allocations.
struct IPv4Reassembly: ~Copyable {
	/// Datagrams in progress at once.
	static let slotCount = 8
	/// Slots one source may hold, so a single peer cannot displace every other
	/// peer's datagrams. Overlay sources are authenticated peer addresses.
	static let slotsPerSource = 4
	/// Largest reassembled payload: 65,535 bytes less a 20-byte header, as Linux
	/// enforces. smoltcp's alloc build grew its buffer to about 128 KiB.
	static let maximumPayload = 65_515
	/// From the first fragment, never refreshed: gVisor `ipv4.ReassembleTimeout`
	/// and Linux `ipfrag_time`. smoltcp uses 60 seconds.
	static let timeout: Duration = .seconds(30)

	/// Slot 0.
	private var first = IPv4ReassemblySlot()
	/// Slots 1 onward; grows to `slotCount - 1` entries. A slot without a key is free.
	private var others = UniqueArray<IPv4ReassemblySlot>()
	private(set) var activeCount = 0
	/// No datagram expires before this instant. Completion leaves it early, which
	/// only costs a rescan; it lets `expire(at:)` skip the table for every packet.
	private var expiryBound: Duration = .zero
	/// The slot the previous fragment used: consecutive fragments of one
	/// datagram skip the table scan (`netstack.reassemble32`).
	private var recentSlot = 0

	private var slotsInUse: Int { 1 + others.count }

	/// The earliest instant at which `expire(at:)` can release a datagram.
	var nextExpiry: Duration? {
		guard activeCount > 0 else { return nil }
		var earliest: Duration?
		for slot in 0..<slotsInUse where key(slot) != nil {
			let deadline = started(slot) + Self.timeout
			if let current = earliest, current <= deadline { continue }
			earliest = deadline
		}
		return earliest
	}

	/// Releases datagrams strictly older than the timeout, as smoltcp's
	/// `remove_expired` compares `expires_at < timestamp`.
	mutating func expire(at now: Duration) {
		guard activeCount > 0, expiryBound < now else { return }
		var bound: Duration?
		for slot in 0..<slotsInUse where key(slot) != nil {
			let deadline = started(slot) + Self.timeout
			if deadline < now {
				release(slot)
			} else if bound.map({ deadline < $0 }) ?? true {
				bound = deadline
			}
		}
		if let bound { expiryBound = bound }
	}

	/// The slot for `key`, claiming one for a new datagram. A source holding its
	/// share replaces its own oldest datagram; otherwise a free slot is used, and
	/// a full table replaces the oldest datagram overall (smoltcp refuses).
	mutating func slot(
		for key: IPv4FragmentKey,
		now: Duration
	) -> Int {
		if let recent = self.key(recentSlot), recent == key { return recentSlot }
		var free: Int?
		var oldest: Int?
		var oldestFromSource: Int?
		var fromSource = 0
		for slot in 0..<slotsInUse {
			guard let existing = self.key(slot) else {
				if free == nil { free = slot }
				continue
			}
			if existing == key {
				recentSlot = slot
				return slot
			}
			if isOlder(slot, than: oldest) { oldest = slot }
			if existing.source == key.source {
				fromSource += 1
				if isOlder(slot, than: oldestFromSource) { oldestFromSource = slot }
			}
		}
		let chosen: Int
		if fromSource >= Self.slotsPerSource, let own = oldestFromSource {
			release(own)
			chosen = own
		} else if let free {
			chosen = free
		} else if slotsInUse < Self.slotCount {
			// One allocation for the other slots, when datagrams first overlap.
			if others.isEmpty { others.reserveCapacity(Self.slotCount - 1) }
			chosen = slotsInUse
			others.append(IPv4ReassemblySlot())
		} else if let oldest {
			release(oldest)
			chosen = oldest
		} else {
			preconditionFailure("A full reassembly table has an occupied slot")
		}
		let deadline = now + Self.timeout
		if activeCount == 0 || deadline < expiryBound { expiryBound = deadline }
		update(chosen) {
			$0.key = key
			$0.started = now
		}
		activeCount += 1
		recentSlot = chosen
		return chosen
	}

	/// Moves a slot's assembler out so the caller can deliver its payload while
	/// mutating the rest of the interface; `restore(_:at:)` returns it.
	mutating func takeAssembler(_ slot: Int) -> FragmentAssembler {
		update(slot) { exchange(&$0.assembler, with: FragmentAssembler()) }
	}

	mutating func restore(
		_ assembler: consuming FragmentAssembler,
		at slot: Int
	) {
		if slot == 0 {
			first.assembler = assembler
		} else {
			others[slot - 1].assembler = assembler
		}
	}

	/// Frees a completed datagram's slot. Its byte storage stays allocated for
	/// the next datagram, as smoltcp's `Vec` does (`netstack.reassemble32`).
	mutating func finish(_ slot: Int) {
		precondition(key(slot) != nil)
		update(slot) { $0.key = nil }
		activeCount -= 1
	}

	/// Retained byte capacity of a slot, observed by reassembly tests.
	func storageCapacity(_ slot: Int) -> Int {
		if slot == 0 { return first.assembler.storageCapacity }
		return slot < slotsInUse ? others[slot - 1].assembler.storageCapacity : 0
	}

	/// Evicted or expired datagrams also return their byte storage, so memory
	/// held after a burst of large fragments returns to zero once idle.
	private mutating func release(_ slot: Int) {
		update(slot) {
			$0.key = nil
			$0.assembler.release()
		}
		activeCount -= 1
	}

	private func key(_ slot: Int) -> IPv4FragmentKey? {
		slot == 0 ? first.key : others[slot - 1].key
	}

	private func started(_ slot: Int) -> Duration {
		slot == 0 ? first.started : others[slot - 1].started
	}

	private mutating func update<Result: ~Copyable>(
		_ slot: Int,
		_ body: (inout IPv4ReassemblySlot) -> Result
	) -> Result {
		if slot == 0 { return body(&first) }
		return body(&others[slot - 1])
	}

	private func isOlder(
		_ slot: Int,
		than other: Int?
	) -> Bool {
		guard let other else { return true }
		return started(slot) < started(other)
	}
}

/// One `IPv4Reassembly` entry. Module-level rather than nested, as for
/// `RawPacketEntry`: Swift 6.4.1 crashed emitting metadata for a private nested
/// `UniqueArray` element.
struct IPv4ReassemblySlot: ~Copyable {
	var key: IPv4FragmentKey?
	var started: Duration = .zero
	var assembler = FragmentAssembler()
}
