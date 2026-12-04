// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if APPLE_26_SUBSTITUTES
	public import BasicContainers

	/// The Apple 26 stand-in for `Swift.UniqueBox` (Apple 27): one uniquely owned
	/// heap value, held in a one-element fixed-capacity Collections array so no
	/// unsafe code is needed (`RigidArray` has no growth path to inline).
	@frozen
	@usableFromInline
	package struct UniqueBox<Value: ~Copyable>: ~Copyable {
		@usableFromInline
		var storage: BasicContainers::RigidArray<Value>

		@inlinable
		@inline(always)
		package init(_ initialValue: consuming Value) {
			storage = BasicContainers::RigidArray(capacity: 1)
			storage.append(initialValue)
		}

		@inlinable
		@inline(always)
		package var value: Value {
			@inline(always) _read { yield storage[0] }
			@inline(always) _modify { yield &storage[0] }
		}

		@inlinable
		@inline(always)
		package var span: Swift::Span<Value> {
			@_lifetime(borrow self)
			@inline(always) get { storage.span }
		}

		@inlinable
		@inline(always)
		package var mutableSpan: Swift::MutableSpan<Value> {
			@_lifetime(&self)
			@inline(always) mutating get { storage.mutableSpan }
		}

		@inlinable
		@inline(always)
		package consuming func consume() -> Value {
			storage.removeLast()
		}
	}

	extension UniqueBox: Sendable where Value: Sendable & ~Copyable {}

	extension UniqueBox where Value: Copyable {
		@inlinable
		@inline(always)
		package func clone() -> Self {
			Self(value)
		}
	}
#else
	@usableFromInline
	package typealias UniqueBox<Value: ~Copyable> = Swift::UniqueBox<Value>
#endif
