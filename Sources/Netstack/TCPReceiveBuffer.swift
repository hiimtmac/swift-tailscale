// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Out-of-order runs: four by default, matching the selected smoltcp
/// ASSEMBLER_MAX_SEGMENT_COUNT. The node allows more (gVisor's queue has no such
/// small bound) so bursty relay loss does not also discard later segments.
/// Coverage insertion is transactional; overflow must not overwrite saved bytes.
struct TCPReceiveBuffer: ~Copyable {
	static let runCapacity = 32
	var buffer: TCPByteBuffer
	private(set) var ranges: InlineArray<32, Range<Int>> = .init(repeating: 0..<0)
	private(set) var rangeCount = 0
	let maximumRuns: Int

	init(
		capacity: Int,
		limit: Int? = nil,
		maximumRuns: Int = 4
	) {
		precondition(maximumRuns >= 1 && maximumRuns <= Self.runCapacity)
		buffer = TCPByteBuffer(capacity: capacity, limit: limit)
		self.maximumRuns = maximumRuns
	}

	mutating func insert(
		_ bytes: Span<UInt8>,
		at offset: Int
	) -> Bool {
		guard !bytes.isEmpty else { return true }
		precondition(
			offset >= 0 && offset <= buffer.available && bytes.count <= buffer.available - offset
		)
		// With no gap to track, commit directly without constructing the 33-range
		// merge buffer; this measurably speeds the Echo64 benchmark.
		if offset == 0, rangeCount == 0 {
			buffer.writeUnallocated(bytes, at: 0)
			buffer.commit(bytes.count)
			return true
		}
		var merged: InlineArray<33, Range<Int>> = .init(repeating: 0..<0)
		var count = 0
		var pending = offset..<(offset + bytes.count)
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
		let advance = merged[0].lowerBound == 0 ? merged[0].upperBound : 0
		let first = advance > 0 ? 1 : 0
		guard count - first <= maximumRuns else { return false }
		buffer.writeUnallocated(bytes, at: offset)
		buffer.commit(advance)
		rangeCount = count - first
		for i in 0..<rangeCount {
			ranges[i] =
				(merged[first + i].lowerBound - advance)..<(merged[first + i].upperBound - advance)
		}
		return true
	}
}
