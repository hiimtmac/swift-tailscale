// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if APPLE_26_SUBSTITUTES
	/// The Apple 26 stand-in for `Swift.BorrowingIteratorProtocol` (Apple 27).
	@usableFromInline
	package protocol BorrowingIteratorProtocol<Element, Failure>: ~Copyable, ~Escapable {
		associatedtype Element: ~Copyable
		associatedtype Failure: Error = Never

		@_lifetime(&self)
		@_lifetime(self: copy self)
		mutating func nextSpan(maxCount: Int) throws(Failure) -> Swift::Span<Element>

		@_lifetime(self: copy self)
		mutating func skip(by maxOffset: Int) throws(Failure) -> Int
	}

	extension BorrowingIteratorProtocol where Self: ~Copyable & ~Escapable, Element: ~Copyable {
		@inlinable
		@inline(always)
		@_lifetime(&self)
		@_lifetime(self: copy self)
		package mutating func nextSpan() throws(Failure) -> Swift::Span<Element> {
			try nextSpan(maxCount: Int.max)
		}

		@inlinable
		@inline(always)
		@_lifetime(self: copy self)
		package mutating func skip(by maxOffset: Int) throws(Failure) -> Int {
			precondition(maxOffset >= 0, "cannot skip a negative number of elements")
			var skipped = 0
			while skipped < maxOffset {
				let count = try nextSpan(maxCount: maxOffset - skipped).count
				if count == 0 { break }
				skipped += count
			}
			return skipped
		}
	}

	/// The Apple 26 stand-in for `Swift.BorrowingIteratorAdapter` (Apple 27): one
	/// borrowed element per chunk from a copyable iterator. As in Swift 6.4,
	/// `nextSpan` advances once regardless of `maxCount`.
	@usableFromInline
	package struct BorrowingIteratorAdapter<Iterator: IteratorProtocol>: Compatibility::BorrowingIteratorProtocol {
		@usableFromInline
		package typealias Element = Iterator.Element
		@usableFromInline
		package typealias Failure = Never
		@usableFromInline
		var iterator: Iterator
		@usableFromInline
		var current: Element?

		@inlinable
		@inline(always)
		package init(iterator: Iterator) {
			self.iterator = iterator
		}

		@inlinable
		@inline(always)
		@_lifetime(&self)
		package mutating func nextSpan(maxCount: Int) -> Swift::Span<Element> {
			current = iterator.next()
			return current._span()
		}
	}

	/// The Apple 26 stand-in for `Swift.Iterable` (Apple 27). This protocol is not
	/// compiler-known, so consumers iterate with explicit `nextSpan` loops rather
	/// than borrowing `for`-`in`.
	@usableFromInline
	package protocol Iterable<Element, Failure>: ~Copyable, ~Escapable {
		associatedtype Element: ~Copyable where Element == BorrowingIterator.Element
		associatedtype Failure: Error = Never where Failure == BorrowingIterator.Failure
		associatedtype BorrowingIterator: Compatibility::BorrowingIteratorProtocol & ~Copyable & ~Escapable

		@_lifetime(borrow self)
		func makeBorrowingIterator() -> BorrowingIterator
	}

	/// The Apple 26 stand-in for `Span.BorrowingIterator` (Apple 27).
	@frozen
	@usableFromInline
	package struct SpanBorrowingIterator<Element: ~Copyable>: ~Copyable, ~Escapable,
		Compatibility::BorrowingIteratorProtocol
	{
		@usableFromInline
		package typealias Failure = Never
		@usableFromInline
		let storage: Swift::Span<Element>
		@usableFromInline
		var position = 0

		@inlinable
		@inline(always)
		@_lifetime(copy elements)
		package init(_ elements: Swift::Span<Element>) {
			storage = elements
		}

		@inlinable
		@inline(always)
		@_lifetime(&self)
		@_lifetime(self: copy self)
		package mutating func nextSpan(maxCount: Int) -> Swift::Span<Element> {
			precondition(maxCount >= 0, "a chunk size cannot be negative")
			let start = position
			position += Swift::min(maxCount, storage.count - position)
			return storage.extracting(start..<position)
		}

		@inlinable
		@inline(always)
		@_lifetime(self: copy self)
		package mutating func skip(by maxOffset: Int) -> Int {
			precondition(maxOffset >= 0, "cannot skip a negative number of elements")
			let skipped = Swift::min(maxOffset, storage.count - position)
			position += skipped
			return skipped
		}
	}

	extension Swift::Span: Compatibility::Iterable where Element: ~Copyable {
		@usableFromInline
		package typealias BorrowingIterator = Compatibility::SpanBorrowingIterator<Element>

		@inlinable
		@inline(always)
		@_disfavoredOverload
		@_lifetime(borrow self)
		package func makeBorrowingIterator() -> Compatibility::SpanBorrowingIterator<Element> {
			Compatibility::SpanBorrowingIterator(self)
		}
	}
#else
	@usableFromInline
	package typealias BorrowingIteratorProtocol = Swift::BorrowingIteratorProtocol
	@usableFromInline
	package typealias Iterable = Swift::Iterable
	@usableFromInline
	package typealias BorrowingIteratorAdapter<Iterator: IteratorProtocol> = Swift::BorrowingIteratorAdapter<Iterator>
#endif
