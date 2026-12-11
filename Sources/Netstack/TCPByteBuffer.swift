// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Uniquely owned ring. A read returns one contiguous run, as smoltcp's recv
/// closure does; a write may fill both sides of the wrap. Storage starts at
/// `capacity` and grows on demand up to `limit`, so an idle socket keeps its
/// small allocation while a bulk sender can keep a full window in flight.
struct TCPByteBuffer: ~Copyable {
	private var storage: UniqueArray<UInt8>
	private var head = 0
	private(set) var count = 0
	/// The most bytes the ring may hold; equal to `capacity` for a fixed ring.
	let limit: Int
	/// Currently allocated bytes.
	var capacity: Int { storage.count }
	var available: Int { limit - count }

	init(
		capacity: Int,
		limit: Int? = nil
	) {
		let limit = limit ?? capacity
		precondition(capacity >= 0 && limit >= capacity && limit <= 1 << 30)
		self.limit = limit
		storage = UniqueArray(capacity: capacity)
		storage.edit { $0.append(repeating: 0, count: capacity) }
	}

	mutating func append(_ bytes: Span<UInt8>) -> Int {
		let length = min(bytes.count, available)
		writeUnallocated(bytes.extracting(..<length), at: 0)
		commit(length)
		return length
	}

	/// Doubles storage (at least to `required`, at most to `limit`), moving the
	/// whole ring, in order from `head`, to the start of the new storage. That
	/// keeps uncommitted out-of-order bytes a receiver has already written.
	private mutating func grow(toHold required: Int) {
		guard required > capacity else { return }
		let grown = min(limit, max(required, capacity * 2))
		var replacement = UniqueArray<UInt8>(capacity: grown)
		let first = capacity - head
		if first > 0 { replacement.append(copying: storage.span.extracting(head..<capacity)) }
		if head > 0 { replacement.append(copying: storage.span.extracting(0..<head)) }
		replacement.edit { $0.append(repeating: 0, count: grown - capacity) }
		storage = consume replacement
		head = 0
	}

	mutating func writeUnallocated(
		_ bytes: Span<UInt8>,
		at offset: Int
	) {
		precondition(offset >= 0 && offset <= available && bytes.count <= available - offset)
		guard !bytes.isEmpty else { return }
		grow(toHold: count + offset + bytes.count)
		let start = (head + count + offset) % capacity
		let first = min(bytes.count, capacity - start)
		// Like smoltcp's ring, copy the contiguous suffix and then any wrapped
		// prefix. Equal-length replacement retains the fixed storage allocation.
		storage.replaceSubrange(start..<(start + first), copying: bytes.extracting(..<first))
		if first < bytes.count {
			storage.replaceSubrange(0..<(bytes.count - first), copying: bytes.extracting(first...))
		}
	}

	mutating func commit(_ length: Int) {
		precondition(length >= 0 && length <= available)
		count += length
	}

	mutating func removeFirst(_ length: Int) {
		precondition(length >= 0 && length <= count)
		if capacity > 0 { head = (head + length) % capacity }
		count -= length
	}

	borrowing func withReadable<R: ~Copyable>(
		offset: Int = 0,
		maximumLength: Int = Int.max,
		_ body: (Span<UInt8>) -> R
	) -> R {
		precondition(offset >= 0 && maximumLength >= 0)
		let start = capacity == 0 ? 0 : (head + offset) % capacity
		let length = min(max(0, count - offset), maximumLength, capacity - start)
		return body(storage.span.extracting(start..<(start + length)))
	}
}
