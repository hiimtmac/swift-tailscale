// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Bounded handshake backlog: keep the newest packets in arrival order.
///
/// Rust keeps 32 packets. In a 96-connection burst, SYNs waiting for a session
/// overflowed that queue (6 of 38 dropped in one run), and each waited 1–7 s for
/// TCP retransmission. wireguard-go stages up to 128 read batches of up to 128
/// packets (`QueueStagedSize = conn.IdealBatchSize`), so Go retains such
/// bursts (reference difference W7).
struct PacketQueue: ~Copyable, Sendable {
	static let capacity = 1024
	private var packets = UniqueArray<Packet>()
	/// Index of the oldest packet once the queue is full and has wrapped.
	private var oldest = 0
	var count: Int { packets.count }

	mutating func append(_ packet: consuming Packet) {
		guard packets.count == Self.capacity else {
			packets.append(packet)
			return
		}
		// Overwrite the oldest packet in place instead of shifting the whole backlog.
		_ = exchange(&packets[oldest], with: packet)
		oldest = (oldest + 1) % Self.capacity
	}

	mutating func drain() -> UniqueArray<Packet> {
		if oldest != 0 {
			// Restore arrival order: rotate left by `oldest` with three reversals.
			reverse(0..<oldest)
			reverse(oldest..<packets.count)
			reverse(0..<packets.count)
			oldest = 0
		}
		return exchange(&packets, with: UniqueArray())
	}

	mutating func clear() {
		packets = UniqueArray()
		oldest = 0
	}

	private mutating func reverse(_ range: Range<Int>) {
		var low = range.lowerBound
		var high = range.upperBound - 1
		while low < high {
			packets.swapAt(low, high)
			low += 1
			high -= 1
		}
	}
}
