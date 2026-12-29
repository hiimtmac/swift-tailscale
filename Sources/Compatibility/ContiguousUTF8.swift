// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Keeps a string's UTF-8 alive so that it can be borrowed as a `UTF8Span`.
///
/// `String.utf8Span` is unavailable on 32-bit watchOS (arm64_32), where a small
/// string's bytes are not contiguous in memory. Only that platform copies them.
package struct ContiguousUTF8 {
	#if os(watchOS) && _pointerBitWidth(_32)
		@usableFromInline let bytes: ContiguousArray<UInt8>

		@inlinable @inline(always)
		package init(_ string: String) {
			bytes = ContiguousArray(string.utf8)
		}

		@inlinable
		package var utf8Span: UTF8Span {
			@inline(always)
			@_lifetime(borrow self)
			borrowing get {
				// A String's UTF-8 view is always valid UTF-8.
				try! UTF8Span(validating: bytes.span)
			}
		}
	#else
		@usableFromInline let string: String

		@inlinable @inline(always)
		package init(_ string: String) {
			self.string = string
		}

		@inlinable
		package var utf8Span: UTF8Span {
			@inline(always)
			@_lifetime(borrow self)
			borrowing get { string.utf8Span }
		}
	#endif
}
