// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if APPLE_26_SUBSTITUTES
	public import BasicContainers

	/// Owns Collections storage while matching the safe native member signatures.
	/// In particular, Collections insertion/removal ranges do not escape this API.
	@usableFromInline
	package struct UniqueArray<Element: ~Copyable>: ~Copyable {
		@usableFromInline
		var storage: BasicContainers::UniqueArray<Element>

		@inlinable
		@inline(always)
		package init() {
			storage = BasicContainers::UniqueArray()
		}

		@inlinable
		@inline(always)
		package init(capacity: Int) {
			storage = BasicContainers::UniqueArray(minimumCapacity: capacity)
		}

		@inlinable
		@inline(always)
		package init(minimumCapacity: Int) {
			storage = BasicContainers::UniqueArray(minimumCapacity: minimumCapacity)
		}

		@inlinable
		@inline(always)
		package init<E: Error>(
			capacity: Int,
			initializingWith body: (inout Swift::OutputSpan<Element>) throws(E) -> Void
		) throws(E) {
			storage = try BasicContainers::UniqueArray(capacity: capacity, initializingWith: body)
		}

		@inlinable
		@inline(always)
		init(storage: consuming BasicContainers::UniqueArray<Element>) {
			self.storage = storage
		}

		@inlinable
		@inline(always)
		package var count: Int { storage.count }
		@inlinable
		@inline(always)
		package var isEmpty: Bool { storage.isEmpty }
		@inlinable
		@inline(always)
		package var capacity: Int { storage.capacity }
		@inlinable
		@inline(always)
		package var freeCapacity: Int { storage.freeCapacity }
		@inlinable
		@inline(always)
		package var startIndex: Int { storage.startIndex }
		@inlinable
		@inline(always)
		package var endIndex: Int { storage.endIndex }
		@inlinable
		@inline(always)
		package var indices: Range<Int> { storage.indices }

		@inlinable
		@inline(always)
		package var span: Swift::Span<Element> {
			@_lifetime(borrow self)
			@inline(always) get { storage.span }
		}

		@inlinable
		@inline(always)
		package var mutableSpan: Swift::MutableSpan<Element> {
			@_lifetime(&self)
			@inline(always) mutating get { storage.mutableSpan }
		}

		@inlinable
		@inline(always)
		package subscript(position: Int) -> Element {
			@inline(always) _read { yield storage[position] }
			@inline(always) _modify { yield &storage[position] }
		}

		@inlinable
		@inline(always)
		package mutating func setCapacity(_ newCapacity: Int) {
			storage.setCapacity(newCapacity)
		}

		@inlinable
		@inline(always)
		package mutating func reserveCapacity(_ capacity: Int) {
			storage.reserveCapacity(capacity)
		}

		@inlinable
		@inline(always)
		package mutating func edit<E: Error, R: ~Copyable>(
			_ body: (inout Swift::OutputSpan<Element>) throws(E) -> R
		) throws(E) -> R {
			try storage.edit(body)
		}

		@inlinable
		@inline(always)
		package mutating func append(_ item: consuming Element) {
			storage.append(item)
		}

		@inlinable
		@inline(always)
		package mutating func append<E: Error>(
			addingCount newItemCount: Int,
			initializingWith initializer: (inout Swift::OutputSpan<Element>) throws(E) -> Void
		) throws(E) {
			try storage.append(addingCount: newItemCount, initializingWith: initializer)
		}

		@inlinable
		@inline(always)
		package mutating func append(moving items: inout Swift::OutputSpan<Element>) {
			storage.append(moving: &items)
		}

		@inlinable
		@inline(always)
		package mutating func insert(
			_ item: consuming Element,
			at index: Int
		) {
			_ = storage.insert(item, at: index)
		}

		@inlinable
		@inline(always)
		package mutating func insert<E: Error>(
			addingCount newItemCount: Int,
			at index: Int,
			initializingWith initializer: (inout Swift::OutputSpan<Element>) throws(E) -> Void
		) throws(E) {
			_ = try storage.insert(addingCount: newItemCount, at: index, initializingWith: initializer)
		}

		@inlinable
		@inline(always)
		package mutating func insert(
			moving items: inout Swift::OutputSpan<Element>,
			at index: Int
		) {
			_ = storage.insert(moving: &items, at: index)
		}

		@inlinable
		@inline(always)
		package mutating func removeAll() {
			storage.removeAll()
		}

		@inlinable
		@inline(always)
		@discardableResult
		package mutating func removeLast() -> Element {
			storage.removeLast()
		}

		@inlinable
		@inline(always)
		package mutating func removeLast(_ count: Int) {
			storage.removeLast(count)
		}

		@inlinable
		@inline(always)
		@discardableResult
		package mutating func remove(at index: Int) -> Element {
			storage.remove(at: index)
		}

		@inlinable
		@inline(always)
		package mutating func popLast() -> Element? {
			storage.popLast()
		}

		@inlinable
		@inline(always)
		package mutating func removeSubrange(_ bounds: Range<Int>) {
			_ = storage.removeSubrange(bounds)
		}

		@inlinable
		@inline(always)
		package mutating func removeSubrange(_ bounds: some RangeExpression<Int>) {
			_ = storage.removeSubrange(bounds)
		}

		@inlinable
		@inline(always)
		package mutating func replaceSubrange<E: Error>(
			_ subrange: Range<Int>,
			addingCount newItemCount: Int,
			initializingWith initializer: (inout Swift::OutputSpan<Element>) throws(E) -> Void
		) throws(E) {
			_ = try storage.replaceSubrange(subrange, addingCount: newItemCount, initializingWith: initializer)
		}

		@inlinable
		@inline(always)
		package mutating func replaceSubrange(
			_ subrange: Range<Int>,
			moving items: inout Swift::OutputSpan<Element>
		) {
			_ = storage.replaceSubrange(subrange, moving: &items)
		}

		@inlinable
		@inline(always)
		package mutating func swapAt(
			_ first: Int,
			_ second: Int
		) {
			storage.swapAt(first, second)
		}
	}

	extension UniqueArray: Sendable where Element: Sendable & ~Copyable {}

	extension UniqueArray where Element: Copyable {
		@inlinable
		@inline(always)
		package init(
			repeating repeatedValue: Element,
			count: Int
		) {
			storage = BasicContainers::UniqueArray(repeating: repeatedValue, count: count)
		}

		@inlinable
		@inline(always)
		package init(
			capacity: Int? = nil,
			copying contents: some Sequence<Element>
		) {
			storage = BasicContainers::UniqueArray(capacity: capacity, copying: contents)
		}

		@inlinable
		@inline(always)
		package init(
			capacity: Int? = nil,
			copying span: Swift::Span<Element>
		) {
			storage = BasicContainers::UniqueArray(capacity: capacity, copying: span)
		}

		@inlinable
		@inline(always)
		package func clone() -> Self {
			Self(storage: storage.clone())
		}

		@inlinable
		@inline(always)
		package func clone(capacity: Int) -> Self {
			Self(storage: storage.clone(capacity: capacity))
		}

		@inlinable
		@inline(always)
		package mutating func append(copying elements: Swift::Span<Element>) {
			storage.append(copying: elements)
		}

		@inlinable
		@inline(always)
		package mutating func append(copying elements: some Sequence<Element>) {
			storage.append(copying: elements)
		}

		@inlinable
		@inline(always)
		package mutating func insert(
			copying elements: Swift::Span<Element>,
			at index: Int
		) {
			_ = storage.insert(copying: elements, at: index)
		}

		@inlinable
		@inline(always)
		package mutating func insert(
			copying elements: some Collection<Element>,
			at index: Int
		) {
			_ = storage.insert(copying: elements, at: index)
		}

		@inlinable
		@inline(always)
		package mutating func replaceSubrange(
			_ subrange: Range<Int>,
			copying elements: Swift::Span<Element>
		) {
			_ = storage.replaceSubrange(subrange, copying: elements)
		}

		@inlinable
		@inline(always)
		package mutating func replaceSubrange(
			_ subrange: Range<Int>,
			copying elements: consuming some Collection<Element>
		) {
			_ = storage.replaceSubrange(subrange, copying: elements)
		}
	}

	extension UniqueArray: Compatibility::Iterable where Element: ~Copyable {
		@usableFromInline
		package typealias BorrowingIterator = Compatibility::SpanBorrowingIterator<Element>
		@usableFromInline
		package typealias Failure = Never
		@inlinable
		@inline(always)
		package var underestimatedCount: Int { count }

		@inlinable
		@inline(always)
		@_lifetime(borrow self)
		package func makeBorrowingIterator() -> BorrowingIterator {
			BorrowingIterator(span)
		}
	}
#else
	@usableFromInline
	package typealias UniqueArray<Element: ~Copyable> = Swift::UniqueArray<Element>
#endif
