// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

struct TCPSocketSlot: ~Copyable {
	let generation: UInt64
	var released = false
	/// Accepted for a destination the stack does not own (exit-node forwarding),
	/// so address removal does not reset it.
	var forwarded = false { didSet { quiet = false } }
	/// The connection for read-only code that borrows the socket table. A release
	/// build copied the whole connection for each such read through
	/// ``connection``'s accessor; this reads it in place.
	private(set) var current: TCPConnection
	/// The connection for mutation; read through ``current``. Every mutation
	/// clears ``quiet``, in place: a property observer on a noncopyable property
	/// cannot modify it in place. The stable coroutine accessors, as in
	/// `UniqueArray`'s subscript: with Swift 6.4.3, `yielding` accessors
	/// (experimental `CoroutineAccessors`) build in debug, but a release link
	/// needs `swift_deletedCalleeAllocatedCoroutineMethodErrorTwc`, which the
	/// runtime does not export.
	var connection: TCPConnection {
		_read { yield current }
		_modify {
			quiet = false
			yield &current
		}
	}
	/// Set by `pollTCP` once the connection had nothing to send. Until
	/// ``wake`` (never, if nil) the runner skips it, because `poll` would
	/// return nil again; any change to the connection or the slot clears it.
	var quiet = false
	var wake: Duration?

	init(generation: UInt64, connection: consuming TCPConnection) {
		self.generation = generation
		self.current = connection
	}

	/// The runner can skip this socket at `now`.
	func isQuiet(at now: Duration) -> Bool {
		guard quiet else { return false }
		guard let wake else { return true }
		return now < wake
	}

	/// Records that `poll` returned nil: quiet until its earliest timer.
	mutating func markQuiet() {
		wake = current.pollWake
		quiet = true
	}
}
