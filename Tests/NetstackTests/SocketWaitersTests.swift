// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Netstack

@Suite("Socket waiter readiness and ownership")
struct SocketWaitersTests {
	@Test("Only ready waiters are removed; shutdown finishes the rest")
	func readiness() async throws(any Error) {
		var stack = StackInterface(configuration: .init())
		let listener = try stack.listenTCP(at: tcpLocal)
		var waiters = SocketWaiters()
		let (ready, readySignal) = AsyncStream<Void>.makeStream()
		let (pending, pendingSignal) = AsyncStream<Void>.makeStream()
		waiters.append(id: 1, condition: .changed, continuation: readySignal)
		waiters.append(id: 2, condition: .accept(listener), continuation: pendingSignal)
		waiters.signal(
			sockets: stack.tcpSockets,
			listeners: stack.tcpListeners,
			udpSockets: stack.udpSockets,
			closed: false
		)
		let remaining = waiters.count
		#expect(remaining == 1)
		// The resumed task's cleanup cannot remove another registration.
		waiters.remove(id: 1)
		waiters.signal(
			sockets: stack.tcpSockets,
			listeners: stack.tcpListeners,
			udpSockets: stack.udpSockets,
			closed: false
		)
		let unchanged = waiters.count
		#expect(unchanged == 1)
		waiters.signal(
			sockets: stack.tcpSockets,
			listeners: stack.tcpListeners,
			udpSockets: stack.udpSockets,
			closed: true
		)
		let empty = waiters.count
		#expect(empty == 0)
		var first = ready.makeAsyncIterator()
		var second = pending.makeAsyncIterator()
		#expect(await first.next() == nil)
		#expect(await second.next() == nil)
	}

	@Test("Cancellation removal is idempotent and preserves a neighboring waiter")
	func remove() async {
		let stack = StackInterface(configuration: .init())
		var waiters = SocketWaiters()
		let (_, signal) = AsyncStream<Void>.makeStream()
		let (remaining, otherSignal) = AsyncStream<Void>.makeStream()
		defer { signal.finish() }
		waiters.append(id: 4, condition: .changed, continuation: signal)
		waiters.append(id: 5, condition: .changed, continuation: otherSignal)
		waiters.remove(id: 4)
		waiters.remove(id: 4)
		let count = waiters.count
		#expect(count == 1)
		waiters.signal(
			sockets: stack.tcpSockets,
			listeners: stack.tcpListeners,
			udpSockets: stack.udpSockets,
			closed: false
		)
		var iterator = remaining.makeAsyncIterator()
		#expect(await iterator.next() == nil)
	}
}
