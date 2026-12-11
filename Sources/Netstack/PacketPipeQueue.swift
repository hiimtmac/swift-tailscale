// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Tunnel

/// AsyncStream carries wakeups only. The actor retains the noncopyable packets;
/// cancellation cannot strand ownership inside a cancelled stream iterator.
actor PacketPipeQueue {
	private let capacity: Int?
	/// Batch admission (N10): a sender waits while this many packets are queued,
	/// then queues its whole batch, so the queue holds at most `highWater` plus one
	/// batch. Unlike `capacity`, admission stays per batch, preserving the
	/// moved-storage fast path measured for pipe64.
	private let highWater: Int?
	private var packets = UniqueArray<Packet>()
	private var closed = false
	private var receiving = false
	private var receiver: AsyncStream<Void>.Continuation?
	private var sender: AsyncStream<Void>.Continuation?
	private var receiverObservers: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var senderObservers: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var nextObserver: UInt64 = 0

	init(
		capacity: Int?,
		highWater: Int? = nil
	) {
		precondition(highWater == nil || capacity == nil)
		precondition(highWater.map { $0 > 0 } ?? true)
		self.capacity = capacity
		self.highWater = highWater
	}

	func send(_ input: consuming UniqueArray<Packet>) async throws(NetstackError) {
		// Moving a ready batch preserves its unique storage and avoids a second
		// allocation. The pipe64 synchronization capture improves 38% with 11 fewer
		// allocations. Bounded queues
		// retain the per-packet backpressure path.
		if capacity == nil, packets.isEmpty, !input.isEmpty {
			guard !Task.isCancelled else { throw .cancelled }
			guard !closed else { throw .closed }
			packets = consume input
			receiver?.finish()
			return
		}
		var input = consume input
		if let highWater {
			while packets.count >= highWater {
				try await waitForSpace()
			}
			guard !Task.isCancelled else { throw .cancelled }
			guard !closed else { throw .closed }
			guard !input.isEmpty else { return }
			if packets.isEmpty {
				packets = consume input
			} else {
				input.edit { packets.append(moving: &$0) }
			}
			receiver?.finish()
			return
		}
		for i in 0..<input.count {
			while !hasCapacity {
				try await waitForSpace()
			}
			guard !Task.isCancelled else { throw .cancelled }
			guard !closed else { throw .closed }
			packets.append(Packet.take(from: &input[i]))
			receiver?.finish()
		}
	}

	func receive() async throws(NetstackError) -> UniqueArray<Packet>? {
		guard !receiving else { throw .concurrentReceive }
		receiving = true
		defer {
			receiving = false
			receiver = nil
		}
		while packets.isEmpty {
			guard !Task.isCancelled else { throw .cancelled }
			guard !closed else { return nil }
			let (stream, wake) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
			receiver = wake
			for observer in receiverObservers.values { observer.finish() }
			receiverObservers.removeAll()
			sender?.finish()
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
		}
		guard !Task.isCancelled else { throw .cancelled }
		sender?.finish()
		return exchange(&packets, with: UniqueArray())
	}

	func close() {
		closed = true
		receiver?.finish()
		sender?.finish()
		for observer in receiverObservers.values { observer.finish() }
		receiverObservers.removeAll()
		for observer in senderObservers.values { observer.finish() }
		senderObservers.removeAll()
	}

	/// Suspends until `receive()` drains the queue or `close()` runs.
	private func waitForSpace() async throws(NetstackError) {
		guard !closed else { throw .closed }
		guard !Task.isCancelled else { throw .cancelled }
		let (stream, wake) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		sender = wake
		for observer in senderObservers.values { observer.finish() }
		senderObservers.removeAll()
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
		sender = nil
	}

	private var hasCapacity: Bool {
		guard let capacity else { return true }
		if capacity == 0 { return receiver != nil && packets.isEmpty }
		return packets.count < capacity
	}

	/// Deterministic readiness observation used by integration tests.
	func waitForReceiver() async {
		guard receiver == nil, !closed, !Task.isCancelled else { return }
		let id = nextObserver
		nextObserver += 1
		let (stream, wake) = AsyncStream<Void>.makeStream()
		receiverObservers[id] = wake
		defer { receiverObservers.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}

	func waitForBackpressure() async {
		guard sender == nil, !closed, !Task.isCancelled else { return }
		let id = nextObserver
		nextObserver += 1
		let (stream, wake) = AsyncStream<Void>.makeStream()
		senderObservers[id] = wake
		defer { senderObservers.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}
}
