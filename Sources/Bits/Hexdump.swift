// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Only Apple needs it: there `Iterable` is the Compatibility substitute protocol.
// Elsewhere it is the standard library protocol.
#if APPLE_26_SUBSTITUTES
	package import Compatibility
#endif

extension Iterable where Self: ~Copyable & ~Escapable, Element == UInt8, Failure == Never {
	@_lifetime(borrow self)
	package func hex(_ letterCase: HexCase) -> HexIter<BorrowingIterator> {
		HexIter(makeBorrowingIterator(), case: letterCase)
	}

	@_lifetime(borrow self)
	package func hexdump(_ letterCase: HexCase) -> HexdumpIter<BorrowingIterator> {
		HexdumpIter(makeBorrowingIterator(), case: letterCase)
	}

	package func hexdumpString(_ letterCase: HexCase) -> String {
		var iterator = hexdump(letterCase)
		var result = ""
		while let line = iterator.next() {
			line.append(to: &result)
		}
		return result
	}

	/// Writes ASCII digits in order, propagating the first writer error immediately.
	/// A nonthrowing closure infers `Failure == Never`.
	package func writeHex<WriteFailure: Error>(
		case letterCase: HexCase,
		write: (UInt8) throws(WriteFailure) -> Void
	) throws(WriteFailure) {
		var iterator = hex(letterCase)
		while let pair = iterator.next() {
			try write(pair[0])
			try write(pair[1])
		}
	}
}
