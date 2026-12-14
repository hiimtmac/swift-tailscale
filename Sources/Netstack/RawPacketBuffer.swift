// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import DequeModule
import Tunnel

/// The raw socket's byte and message limits are independent. A wrap consumes a
/// padding descriptor as well as bytes, preserving smoltcp's observable capacity.
struct RawPacketBuffer: ~Copyable {
	private var bytes: UniqueArray<UInt8>
	private var entries: RigidDeque<RawPacketEntry>
	private let messageCapacity: Int
	private var readByte = 0
	private var usedBytes = 0

	init(
		byteCapacity: Int,
		messageCapacity: Int
	) {
		precondition(byteCapacity >= 0 && messageCapacity >= 0)
		bytes = UniqueArray(capacity: byteCapacity)
		bytes.edit { $0.append(repeating: 0, count: byteCapacity) }
		entries = RigidDeque(capacity: messageCapacity)
		self.messageCapacity = messageCapacity
	}

	@discardableResult
	mutating func append(_ packet: Span<UInt8>) -> Bool {
		guard packet.count <= bytes.count, entries.count < messageCapacity else { return false }
		if usedBytes == 0 { readByte = 0 }
		let free = bytes.count - usedBytes
		guard packet.count <= free else { return false }
		var write = bytes.isEmpty ? 0 : (readByte + usedBytes) % bytes.count
		let contiguous = min(free, bytes.count - write)
		if contiguous < packet.count {
			guard free - contiguous >= packet.count else { return false }
			entries.append(RawPacketEntry(offset: write, count: contiguous, padding: true))
			usedBytes += contiguous
			// A padding entry can fill the last descriptor; the failed append still
			// retains that padding in the reference, and the next read removes it.
			guard entries.count < messageCapacity else { return false }
			write = 0
		}
		entries.append(RawPacketEntry(offset: write, count: packet.count))
		bytes.replaceSubrange(write..<(write + packet.count), copying: packet)
		usedBytes += packet.count
		return true
	}

	/// Whether `take` would return a packet: a message entry, not only padding.
	var hasPacket: Bool {
		for index in 0..<entries.count where !entries[index].padding { return true }
		return false
	}

	mutating func take<Buffer: SocketReceiveBuffer & ~Copyable>(
		maximumLength: Int? = nil,
		as bufferType: Buffer.Type = Packet.self
	) -> Buffer? {
		if !entries.isEmpty, entries[0].padding { dequeue() }
		guard !entries.isEmpty else { return nil }
		let entry = entries[0]
		let count = min(entry.count, maximumLength ?? entry.count)
		let packet = Buffer(copying: bytes.span.extracting(entry.offset..<(entry.offset + count)))
		dequeue()
		return packet
	}

	private mutating func dequeue() {
		let entry = entries.removeFirst()
		usedBytes -= entry.count
		readByte = bytes.isEmpty ? 0 : (readByte + entry.count) % bytes.count
	}
}
