// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Compatibility

/// A sparse array indexed by a byte. Occupied indices map to compact storage
/// in ascending order; rank converts a logical index to its storage position.
@usableFromInline
package struct Array256<Element: ~Copyable>: ~Copyable {
	@usableFromInline
	var occupied: Bitset256 = .empty
	@usableFromInline
	var storage: UniqueArray<Element>

	package init() {
		storage = UniqueArray()
	}

	// Clone directly into owned storage instead of constructing and replacing
	// an empty generic container; measured clone time fell 6–10%.
	private init(
		occupied: Bitset256,
		storage: consuming UniqueArray<Element>
	) {
		self.occupied = occupied
		self.storage = storage
	}

	package static var empty: Self { Self() }

	@inlinable
	package var count: Int { storage.count }
	@inlinable
	package var isEmpty: Bool { occupied.isEmpty }
	@inlinable
	package var bitset: Bitset256 { borrow { occupied } }

	@inlinable
	package func test(_ index: UInt8) -> Bool {
		occupied.test(Int(index))
	}

	package func intersects(_ other: Bitset256) -> Bool {
		occupied.intersects(other)
	}

	#if APPLE_26_SUBSTITUTES
		// Forced on Apple: the substitute storage pushed these past the inliner budget.
		@inlinable
		@inline(always)
		package func intersectionTop(_ other: Bitset256) -> UInt8? {
			occupied.intersectionTop(other).map { UInt8($0) }
		}
	#else
		@inlinable
		package func intersectionTop(_ other: Bitset256) -> UInt8? {
			occupied.intersectionTop(other).map { UInt8($0) }
		}
	#endif

	#if APPLE_26_SUBSTITUTES
		// The substitute storage benefits from specialization on Apple. Keep the
		// native boundary: sharing this optimization regressed Linux BART lookups.
		@inlinable
	#else
		@usableFromInline
	#endif
	func storageIndex(_ index: UInt8) -> Int {
		occupied.rank256(Int(index)) - 1
	}

	#if APPLE_26_SUBSTITUTES
		// Forced on Apple: the substitute storage pushed these past the inliner budget.
		/// A one-element borrowed view of an occupied slot, or an empty view if absent.
		/// The view cannot outlive this array or overlap a storage mutation.
		@inlinable
		@_lifetime(borrow self)
		@inline(always)
		package func slot(at index: UInt8) -> Span<Element> {
			guard test(index) else { return Span() }
			let position = storageIndex(index)
			return storage.span.extracting(position..<position + 1)
		}
	#else
		/// A one-element borrowed view of an occupied slot, or an empty view if absent.
		/// The view cannot outlive this array or overlap a storage mutation.
		@inlinable
		@_lifetime(borrow self)
		package func slot(at index: UInt8) -> Span<Element> {
			guard test(index) else { return Span() }
			let position = storageIndex(index)
			return storage.span.extracting(position..<position + 1)
		}
	#endif

	#if APPLE_26_SUBSTITUTES
		// Forced on Apple: the substitute storage pushed these past the inliner budget.
		/// Exclusive access to one occupied slot, or an empty view if absent.
		/// Storage cannot change shape until this view's last use.
		@inlinable
		@_lifetime(&self)
		@inline(always)
		package mutating func mutableSlot(at index: UInt8) -> MutableSpan<Element> {
			guard test(index) else { return MutableSpan() }
			let position = storageIndex(index)
			return storage.mutableSpan._consumingExtracting(position..<position + 1)
		}
	#else
		/// Exclusive access to one occupied slot, or an empty view if absent.
		/// Storage cannot change shape until this view's last use.
		@inlinable
		@_lifetime(&self)
		package mutating func mutableSlot(at index: UInt8) -> MutableSpan<Element> {
			guard test(index) else { return MutableSpan() }
			let position = storageIndex(index)
			return storage.mutableSpan._consumingExtracting(position..<position + 1)
		}
	#endif

	/// Borrow one occupied value for the duration of a nonescaping closure.
	/// An absent index does not call the closure and returns nil.
	@inlinable
	package func withValue<R: ~Copyable, E: Error>(
		at index: UInt8,
		_ body: (borrowing Element) throws(E) -> R
	) throws(E) -> R? {
		guard test(index) else { return nil }
		return try body(storage.span[storageIndex(index)])
	}

	@inlinable
	package mutating func withMutableValue<R: ~Copyable, E: Error>(
		at index: UInt8,
		_ body: (inout Element) throws(E) -> R
	) throws(E) -> R? {
		guard test(index) else { return nil }
		let position = storageIndex(index)
		var values = storage.mutableSpan
		return try body(&values[position])
	}

	@discardableResult
	@inlinable
	package mutating func insert(
		_ index: UInt8,
		_ value: consuming Element
	) -> Element? {
		if test(index) {
			let position = storageIndex(index)
			var values = storage.mutableSpan
			return exchange(&values[position], with: value)
		}
		// Rank is inclusive: set membership before calculating the new position.
		occupied.set(Int(index))
		storage.insert(value, at: storageIndex(index))
		return nil
	}

	@discardableResult
	@inlinable
	package mutating func remove(_ index: UInt8) -> Element? {
		guard test(index) else { return nil }
		let value = storage.remove(at: storageIndex(index))
		occupied.clear(Int(index))
		return value
	}

	package mutating func clear() {
		occupied = .empty
		storage.removeAll()
	}

	/// Visit borrowed values in ascending index order. The closure does not escape.
	@inlinable
	package func forEachEntry<E: Error>(
		_ body: (UInt8, borrowing Element) throws(E) -> Void
	) throws(E) {
		try Self.visitEntries(words: occupied.words, startingAt: 0, values: storage.span, body: body)
	}

	/// The cutoff is exclusive, including when it is not itself occupied.
	#if APPLE_26_SUBSTITUTES
		@inlinable
	#endif
	package func forEachEntry<E: Error>(
		after index: UInt8,
		_ body: (UInt8, borrowing Element) throws(E) -> Void
	) throws(E) {
		let position = occupied.rank256(Int(index))
		try Self.visitEntries(
			words: occupied.words,
			startingAt: Int(index) + 1,
			values: storage.span.extracting(droppingFirst: position),
			body: body
		)
	}

	/// Values may change, but the storage shape and occupied indices stay fixed.
	package mutating func forEachMutableEntry<E: Error>(
		_ body: (UInt8, inout Element) throws(E) -> Void
	) throws(E) {
		var position = 0
		let indices = occupied.bits()
		var values = storage.mutableSpan
		#if APPLE_26_SUBSTITUTES
			var iterator = indices.makeBorrowingIterator()
			while let index = iterator.next() {
				try body(UInt8(index), &values[position])
				position += 1
			}
		#else
			for index in indices {
				try body(UInt8(index), &values[position])
				position += 1
			}
		#endif
	}

	package func clone<E: Error>(
		with transform: (borrowing Element) throws(E) -> Element
	) throws(E) -> Self {
		var cloned = UniqueArray<Element>()
		cloned.reserveCapacity(count)
		let values = storage.span
		for position in 0..<values.count {
			try cloned.append(transform(values[position]))
		}
		return Self(occupied: occupied, storage: cloned)
	}

	package func debugDescription(format: (borrowing Element) -> String) -> String {
		var result = "{"
		forEachEntry { index, value in
			if result != "{" { result += ", " }
			result += "\(index): \(format(value))"
		}
		return result + "}"
	}
}

extension Array256 where Element: Copyable {
	/// Copying convenience for ordinary values; use withValue for large or
	/// noncopyable elements.
	#if APPLE_26_SUBSTITUTES
		@inlinable
	#endif
	package func get(_ index: UInt8) -> Element? {
		guard test(index) else { return nil }
		return storage.span[storageIndex(index)]
	}

	package subscript(index: UInt8) -> Element {
		get { get(index)! }
		set {
			precondition(test(index), "unoccupied Array256 index")
			insert(index, newValue)
		}
	}

	package init(_ entries: some Sequence<(UInt8, Element)>) {
		self.init()
		for (index, value) in entries { insert(index, value) }
	}

	package var debugDescription: String { debugDescription { String(reflecting: $0) } }
}

extension Array256: Equatable where Element: Equatable {
	@usableFromInline
	package static func == (
		lhs: borrowing Self,
		rhs: borrowing Self
	) -> Bool {
		guard lhs.occupied == rhs.occupied else { return false }
		for position in 0..<lhs.count
		where lhs.storage.span[position] != rhs.storage.span[position] {
			return false
		}
		return true
	}
}

extension Array256 where Element: Hashable {
	// Hashable itself requires Copyable; keep hashing available without making
	// uniquely owned storage implicitly copyable.
	package func hash(into hasher: inout Hasher) {
		occupied.hash(into: &hasher)
		hasher.combine(count)
		for position in 0..<count { hasher.combine(storage.span[position]) }
	}
}

extension Array256: Sendable where Element: Sendable & ~Copyable {}

extension Array256 where Element: Copyable {
	package func clone() -> Self {
		Self(occupied: occupied, storage: storage.clone())
	}
}

extension Array256 where Element: ~Copyable {
	// Scan local words and borrowed compact values to avoid the per-index iterator
	// output buffer. Values retain their unique owner. Measured full traversal
	// improved 27–37%.
	@inlinable
	static func visitEntries<E: Error>(
		words: Span<UInt64>,
		startingAt start: Int,
		values: Span<Element>,
		body: (UInt8, borrowing Element) throws(E) -> Void
	) throws(E) {
		var position = 0
		for wordIndex in (start / 64)..<words.count {
			var word = words[wordIndex]
			if wordIndex == start / 64 { word &= UInt64.max << (start % 64) }
			while word != 0 {
				let index = wordIndex * 64 + word.trailingZeroBitCount
				try body(UInt8(index), values[position])
				position += 1
				word &= word - 1  // Remove the lowest set bit after visiting it.
			}
		}
	}
}
