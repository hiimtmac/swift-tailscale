// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Actor-owned pending socket operations. Completed registrations leave the
/// collection before their tasks resume, so later packet batches cannot signal
/// them repeatedly. Unique storage permits borrowed readiness scans without
/// retaining every AsyncStream continuation.
struct SocketWaiters: ~Copyable {
	private var storage = UniqueArray<SocketWaiter>()
	var count: Int { storage.count }

	mutating func append(
		id: UInt64,
		condition: SocketWaitCondition,
		continuation: AsyncStream<Void>.Continuation
	) {
		storage.append(SocketWaiter(id: id, condition: condition, continuation: continuation))
	}

	mutating func remove(id: UInt64) {
		for index in 0..<storage.count where storage[index].id == id {
			_ = take(at: index)
			return
		}
	}

	private mutating func take(at index: Int) -> SocketWaiter {
		let last = storage.removeLast()
		if index == storage.count { return last }
		return exchange(&storage[index], with: last)
	}

	/// Takes the socket tables, not the interface, which a non-inlined call
	/// copies whole on every runner pass.
	mutating func signal(
		sockets: borrowing UniqueArray<TCPSocketSlot>,
		listeners: [TCPListenerState],
		udpSockets: borrowing UniqueArray<UDPSocketState>,
		closed: Bool
	) {
		var index = 0
		while index < storage.count {
			if closed
				|| StackInterface.socketWaitIsReady(
					storage[index].condition,
					sockets: sockets,
					listeners: listeners,
					udpSockets: udpSockets
				)
			{
				let waiter = take(at: index)
				waiter.continuation.finish()
			} else {
				index += 1
			}
		}
	}
}
