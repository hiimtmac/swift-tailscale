// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A one-value handoff from a channel's event loop to one pump task.
///
/// Every mutation runs on the event loop, inside `StreamChannelState`. A pump
/// registers its continuation from an `eventLoop.execute` it performs anyway,
/// to deliver bytes or complete a write, so a handoff costs no extra wakeup and
/// needs no lock. Two standard `AsyncStream`s did this before. Their
/// unspecialized runtime bookkeeping (generic metadata, continuation arrays)
/// was about 10% of server CPU on pooled small requests; see
/// <doc:ChannelBridge#Loop-confined-pump-handoffs>.
struct LoopHandoff<Value: Sendable>: Sendable {
	private var waiter: CheckedContinuation<Value?, Never>?
	private var pending: Value?
	private(set) var stopped = false

	/// An unconsumed value, which a closed channel must not retain.
	var hasPending: Bool { pending != nil }

	/// Hands `value` to the waiting pump, or keeps it as the newest pending value.
	mutating func publish(_ value: Value) {
		guard !stopped else { return }
		if let waiter {
			self.waiter = nil
			waiter.resume(returning: value)
		} else {
			pending = value
		}
	}

	/// Ends the handoff: a waiting pump receives nil and a pending value is dropped.
	mutating func stop() {
		stopped = true
		pending = nil
		if let waiter {
			self.waiter = nil
			waiter.resume(returning: nil)
		}
	}

	/// Resumes `continuation` with the pending value, or nil once stopped;
	/// otherwise stores it until the next `publish` or `stop`.
	mutating func wait(_ continuation: CheckedContinuation<Value?, Never>) {
		if let pending {
			self.pending = nil
			continuation.resume(returning: pending)
		} else if stopped {
			continuation.resume(returning: nil)
		} else {
			precondition(waiter == nil, "One pump owns each handoff")
			waiter = continuation
		}
	}
}
