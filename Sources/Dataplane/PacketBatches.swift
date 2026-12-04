// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Tunnel

/// A destination-indexed collection whose packet buffers have unique ownership.
/// Dictionary values must be Copyable, so the dictionary stores offsets into
/// UniqueArray rather than owning or boxing the noncopyable packet batches.
package struct PacketBatches<Destination: Hashable>: ~Copyable {
	private var positions: [Destination: Int] = [:]
	private var storage = UniqueArray<PacketBatch<Destination>>()

	package init() {}

	package var batches: Span<PacketBatch<Destination>> {
		@_lifetime(borrow self)
		get { storage.span }
	}

	package consuming func takeBatches() -> UniqueArray<PacketBatch<Destination>> {
		storage
	}

	private func index(for destination: Destination) -> Int? {
		if storage.count == 1 { return storage[0].destination == destination ? 0 : nil }
		return positions[destination]
	}

	private mutating func appendNew(_ batch: consuming PacketBatch<Destination>) {
		// A single-destination batch needs no dictionary. Promote its index only
		// when a second destination arrives; the owned packet buffers stay put.
		if storage.count == 1 { positions[storage[0].destination] = 0 }
		if !storage.isEmpty { positions[batch.destination] = storage.count }
		storage.append(batch)
	}

	package mutating func append(
		_ packet: consuming Packet,
		to destination: Destination
	) {
		let index: Int
		if let existing = self.index(for: destination) {
			index = existing
		} else {
			index = storage.count
			appendNew(PacketBatch(destination: destination))
		}
		// UniqueArray grows by half from one element; routers append packet by
		// packet, so double from four instead of reallocating every few packets.
		if storage[index].packets.freeCapacity == 0 {
			storage[index].packets.reserveCapacity(max(4, storage[index].packets.count * 2))
		}
		storage[index].packets.append(packet)
	}

	package mutating func append(
		_ packets: consuming UniqueArray<Packet>,
		to destination: Destination
	) {
		if let index = index(for: destination) {
			var incoming = consume packets
			incoming.edit { output in storage[index].packets.append(moving: &output) }
		} else {
			appendNew(PacketBatch(destination: destination, packets: packets))
		}
	}
}

extension PacketBatches: Sendable where Destination: Sendable {}
