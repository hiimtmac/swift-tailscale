// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if APPLE_26_SUBSTITUTES
	import Builtin

	/// The Apple 26 stand-in for `Swift.MutableRef` (Apple 27): exclusive,
	/// lifetime-bound access to one value, created from `inout` as natively.
	///
	/// This copies the Swift 6.4 standard library's definition, so Apple builds
	/// accept exactly the programs that Linux builds accept with the native type.
	/// The native type needs Apple 27 only because its runtime metadata ships
	/// with the OS; this module emits its own. `@inlinable` and `@inline(always)`
	/// stand in for the standard library's `@_alwaysEmitIntoClient` and
	/// `@_transparent`.
	@safe
	@usableFromInline
	package struct MutableRef<Value: ~Copyable>: ~Copyable, ~Escapable {
		@usableFromInline
		let pointer: UnsafeMutablePointer<Value>

		@inlinable
		@inline(always)
		@_lifetime(&value)
		package init(_ value: inout Value) {
			// Invariant: `@_lifetime(&value)` keeps the exclusive access to
			// `value` open while this reference exists, so the address stays
			// valid and no other access to `value` can overlap it.
			unsafe pointer = UnsafeMutablePointer(Builtin.unprotectedAddressOf(&value))
		}

		@inlinable
		@inline(always)
		package var value: Value {
			// Copied from the standard library: a derived value depends on this
			// reference, not on one access, which reborrowing
			// (`MutableRef(&reference.value)`) needs. That holds because `pointer`
			// stays valid for this reference's whole lifetime (see `init(_:)`).
			@_unsafeSelfDependentResult
			@inline(always)
			borrow {
				unsafe pointer.pointee
			}
			@_unsafeSelfDependentResult
			@inline(always)
			mutate {
				unsafe &pointer.pointee
			}
		}
	}
#else
	@usableFromInline
	package typealias MutableRef<Value: ~Copyable> = Swift::MutableRef<Value>
#endif
