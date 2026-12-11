// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A broadcast edge for actor-owned state. Cancellation removes each waiter;
/// producers never retain an unbounded history of state changes.
@MainActor
@_spi(BrowserSupport)
public final class BrowserStateSignal {
	public init() {}
	private var serial: UInt64 = 0
	private var waiters: [UInt64: AsyncStream<Void>.Continuation] = [:]

	public func wait() async {
		serial += 1
		let id = serial
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		waiters[id] = continuation
		defer { waiters.removeValue(forKey: id); continuation.finish() }
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}

	public func pulse() {
		let pending = waiters
		waiters.removeAll(keepingCapacity: true)
		for continuation in pending.values { continuation.finish() }
	}
}
