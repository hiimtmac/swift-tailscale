// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if APPLE_26_SUBSTITUTES
	/// The Apple 26 stand-in for `Swift.MutableRef` (Apple 27): exclusive,
	/// lifetime-bound access to one initialized element of a mutable span.
	///
	/// Creating a native reference from an arbitrary `inout` value requires its
	/// address. Without unsafe code, ``withValue(_:_:)`` instead moves the value
	/// into one-element temporary storage for the callback and moves it back.
	@usableFromInline
	package struct MutableRef<Value: ~Copyable>: ~Copyable, ~Escapable {
		@usableFromInline
		var storage: Swift::MutableSpan<Value>

		@inlinable
		@inline(always)
		@_lifetime(copy span)
		init(_ span: consuming Swift::MutableSpan<Value>) {
			storage = span
		}

		@inlinable
		@inline(always)
		package var value: Value {
			@inline(always) _read { yield storage[0] }
			@inline(always) _modify { yield &storage[0] }
		}

		/// Lends the single element of `span` to `body` in place, without moving it.
		/// Use this when the value already lives in contiguous storage.
		@inlinable
		@inline(always)
		package static func withSpan<R: ~Copyable, E: Error>(
			_ span: consuming Swift::MutableSpan<Value>,
			_ body: (consuming Self) throws(E) -> R
		) throws(E) -> R {
			precondition(span.count == 1, "a mutable reference needs exactly one element")
			return try body(Self(span))
		}

		/// Lends `value` to `body` through a reference; the caller's ownership is
		/// restored on return and when `body` throws.
		@inlinable
		@inline(always)
		package static func withValue<R: ~Copyable, E: Error>(
			_ value: inout Value,
			_ body: (consuming Self) throws(E) -> R
		) throws(E) -> R {
			try Swift::withTemporaryAllocation(of: Value.self, capacity: 1) { output throws(E) in
				output.append(consume value)
				do throws(E) {
					let result = try body(Self(output.mutableSpan))
					value = output.removeLast()
					return result
				} catch {
					value = output.removeLast()
					throw error
				}
			}
		}
	}
#else
	@usableFromInline
	package typealias MutableRef<Value: ~Copyable> = Swift::MutableRef<Value>
#endif
