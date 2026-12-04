// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Exclusively owned by a sending session. Swift's mutating access serializes
/// reservations; the eventual peer actor owns that session, so no mutex is needed.
struct NonceGenerator: ~Copyable, Sendable {
	// Rust's value, 2^64 - 1 - 2^14; wireguard-go's RejectAfterMessages is 2^64 - 1 - 2^13.
	static let rejectAfterMessages = UInt64.max - (2 << 13)
	private var nextCounter: UInt64

	init(startingAt counter: UInt64 = 0) {
		precondition(counter <= Self.rejectAfterMessages + 1)
		nextCounter = counter
	}

	/// The entire range is reserved even if the caller drops it before exhaustion.
	mutating func batch(_ count: Int) -> NonceBatch {
		precondition(count >= 0)
		let (end, overflow) = nextCounter.addingReportingOverflow(UInt64(count))
		precondition(!overflow && end <= Self.rejectAfterMessages + 1, "nonce exhausted")
		let batch = NonceBatch(current: nextCounter, end: end)
		nextCounter = end
		return batch
	}

	/// Reserves a single counter, with the same exhaustion checks as `batch(1)`.
	mutating func reserveOne() -> UInt64 {
		let (end, overflow) = nextCounter.addingReportingOverflow(1)
		precondition(!overflow && end <= Self.rejectAfterMessages + 1, "nonce exhausted")
		let counter = nextCounter
		nextCounter = end
		return counter
	}
}

/// Noncopyable so a partially consumed reservation cannot be duplicated.
struct NonceBatch: ~Copyable, Sendable {
	fileprivate var current: UInt64
	fileprivate let end: UInt64

	mutating func next() -> UInt64? {
		guard current != end else { return nil }
		let counter = current
		current += 1
		return counter
	}
}

extension NonceGenerator {
	/// WireGuard's AEAD nonce is four zero bytes followed by the little-endian counter.
	static func transportNonce(_ counter: UInt64) -> InlineArray<12, UInt8> {
		InlineArray { i in i < 4 ? 0 : UInt8(truncatingIfNeeded: counter >> ((i - 4) * 8)) }
	}
}
