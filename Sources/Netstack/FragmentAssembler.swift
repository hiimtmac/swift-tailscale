// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Reassembles one IPv4 payload for an `IPv4Reassembly` slot. The selected alloc
/// build grows byte storage but retains a four-range limit. Later overlapping
/// fragments overwrite earlier bytes.
struct FragmentAssembler: ~Copyable {
	private var storage = UniqueArray<UInt8>()
	private var ranges: InlineArray<4, Range<Int>> = .init(repeating: 0..<0)
	private var rangeCount = 0
	private var totalSize: Int?

	mutating func reset() {
		rangeCount = 0
		totalSize = nil
	}

	/// Drops coverage and byte storage; used for replaced and expired datagrams (N9).
	mutating func release() {
		reset()
		storage = UniqueArray()
	}

	/// Retained byte capacity, observed by reassembly tests.
	var storageCapacity: Int { storage.capacity }

	mutating func setTotalSize(_ size: Int) throws(FragmentError) {
		precondition(size >= 0)
		if let totalSize, totalSize != size { throw .conflictingSize }
		grow(to: size)
		totalSize = size
	}

	mutating func add(
		_ bytes: Span<UInt8>,
		at offset: Int
	) {
		precondition(offset >= 0 && bytes.count <= Int.max - offset)
		let end = offset + bytes.count
		grow(to: end)
		storage.replaceSubrange(offset..<end, copying: bytes)
		guard !bytes.isEmpty else { return }

		// Construct the merged coverage before committing it. smoltcp writes bytes
		// first, then ignores a coverage insertion that needs more than four ranges.
		var merged: InlineArray<5, Range<Int>> = .init(repeating: 0..<0)
		var count = 0
		var pending = offset..<end
		for i in 0..<rangeCount {
			let current = ranges[i]
			if current.upperBound < pending.lowerBound {
				merged[count] = current
				count += 1
			} else if pending.upperBound < current.lowerBound {
				merged[count] = pending
				count += 1
				pending = current
			} else {
				pending =
					min(current.lowerBound, pending.lowerBound)..<max(current.upperBound, pending.upperBound)
			}
		}
		merged[count] = pending
		count += 1
		guard count <= 4 else { return }
		for i in 0..<count { ranges[i] = merged[i] }
		rangeCount = count
	}

	/// The closure keeps the assembled bytes within this exclusive access. Resetting
	/// coverage preserves the allocation, just as Rust's Vec does.
	mutating func withAssembled<Result: ~Copyable>(_ body: (Span<UInt8>) -> Result) -> Result? {
		let front = rangeCount > 0 && ranges[0].lowerBound == 0 ? ranges[0].upperBound : 0
		guard let totalSize, totalSize == front else { return nil }
		reset()
		return body(storage.span.extracting(..<totalSize))
	}

	private mutating func grow(to count: Int) {
		if count > storage.count {
			let growth = count - storage.count
			storage.reserveCapacity(count)
			storage.edit { $0.append(repeating: 0, count: growth) }
		}
	}
}
