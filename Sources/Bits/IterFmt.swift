// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility

/// Reusable element formatter. The closure chooses each element's radix,
/// width, padding, or other presentation; the delimiter appears only between elements.
/// A `Span` source borrows its buffer without copying the elements.
package struct IterFmt<Elements: Iterable & ~Escapable>: ~Escapable
where Elements.Failure == Never, Elements.Element: ~Copyable {
	private let elements: Elements
	private let delimiter: String

	@_lifetime(copy elements)
	package init(
		_ elements: consuming Elements,
		delimiter: String = ""
	) {
		self.elements = elements
		self.delimiter = delimiter
	}

	package func write<Failure: Error>(
		to write: (String) throws(Failure) -> Void,
		format: (borrowing Elements.Element) throws(Failure) -> String
	) throws(Failure) {
		var first = true
		#if APPLE_26_SUBSTITUTES
			// An explicit chunk loop, because borrowing for-in requires the compiler-known
			// Swift.Iterable (Apple 27); Compatibility.Iterable has the same members.
			var iterator = elements.makeBorrowingIterator()
			while true {
				let chunk = iterator.nextSpan(maxCount: .max)
				if chunk.isEmpty { break }
				for index in chunk.indices {
					if first {
						first = false
					} else {
						try write(delimiter)
					}
					try write(format(chunk[index]))
				}
			}
		#else
			for element in elements {
				if first {
					first = false
				} else {
					try write(delimiter)
				}
				try write(format(element))
			}
		#endif
	}

	package func string(format: (borrowing Elements.Element) -> String) -> String {
		var result = ""
		write(to: { result += $0 }, format: format)
		return result
	}
}
