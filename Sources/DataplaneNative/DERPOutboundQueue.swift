// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane

/// A region's bounded send backlog, owned by the `MultiDERP` actor. Producers
/// never wait: when the backlog is full the oldest batch is dropped, as Go's
/// magicsock drops its oldest queued DERP write, so a region that is connecting
/// or slow cannot stall timers, UDP receive or other regions. Rust's queue is
/// unbounded and the earlier Swift handoff made senders wait for the writer;
/// reference difference D14, described in <doc:RelayRegions>.
///
/// Actor isolation, not a lock, protects this state: ThreadSanitizer on Linux
/// cannot see `Synchronization.Mutex`'s contended futex handoff (the Mutex
/// contention diagnostic in RuntimeSupport), and the earlier `Mutex`-based queue
/// produced exactly that report.
struct DERPOutboundBacklog {
	/// Go queues 32 packets; an element is one destination batch, written as one
	/// frame sequence.
	static var capacity: Int { 32 }

	/// Oldest first. At most `capacity` references, so shifting is cheap.
	private var batches: [[DERPDatagram]] = []
	/// The latest hand-off to the current writer; returned to the backlog if its
	/// connection fails (`connectionEnded(failed:)`).
	private var inFlight: [[DERPDatagram]] = []
	private var signal: AsyncStream<Void>.Continuation?
	/// The writer has taken everything and will wait for the signal. The first
	/// offer after a take yields once; later ones need no wake, since the writer
	/// takes everything on that one.
	private var wakeNeeded = false
	private var finished = false

	var isEmpty: Bool { batches.isEmpty && inFlight.isEmpty }

	/// Queues `batch` without waiting. Returns whether an older batch was dropped;
	/// a finished backlog discards the batch.
	@discardableResult
	mutating func offer(_ batch: [DERPDatagram]) -> Bool {
		guard !finished else { return false }
		let full = batches.count == Self.capacity
		if full {
			batches.removeFirst()
		} else if batches.capacity < Self.capacity {
			// Once per buffer: the two alternating buffers then keep their capacity,
			// so offers never reallocate (an emptied swap-in has none).
			batches.reserveCapacity(Self.capacity)
		}
		batches.append(batch)
		if wakeNeeded, let signal {
			wakeNeeded = false
			signal.yield()
		}
		return full
	}

	/// Everything queued, for the writer that was woken. The writer asks again
	/// only after writing the previous hand-off, so that one is written.
	///
	/// The two buffers alternate: the writer drops its copy of the previous
	/// hand-off before asking, so that buffer is unique again and is reused with
	/// its capacity instead of allocating per hand-off. Each take is one actor
	/// hop, which allocates a job in the runtime, so the writer takes only when
	/// woken.
	mutating func take() -> [[DERPDatagram]] {
		wakeNeeded = true
		inFlight.removeAll(keepingCapacity: true)
		swap(&inFlight, &batches)
		return inFlight
	}

	/// Settles the latest hand-off when a connection ends. After a failure it
	/// returns to the front, so the reconnect writes it; batches that were
	/// already written may then be sent twice, which WireGuard's replay window
	/// discards. After an idle close or a configuration change the writer had
	/// written it. The capacity still applies, oldest first.
	mutating func connectionEnded(failed: Bool) {
		if failed, !inFlight.isEmpty {
			batches.insert(contentsOf: inFlight, at: 0)
			if batches.count > Self.capacity { batches.removeFirst(batches.count - Self.capacity) }
		}
		inFlight.removeAll(keepingCapacity: true)
	}

	/// Starts a connection's wake signal, ending the previous connection's.
	mutating func attach() -> AsyncStream<Void> {
		signal?.finish()
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		signal = continuation
		// A new writer waits for the signal before its first take.
		wakeNeeded = batches.isEmpty
		if !wakeNeeded { continuation.yield() }
		return stream
	}

	/// Discards queued batches and ends the writer's wake signal.
	mutating func finish() {
		finished = true
		batches.removeAll()
		inFlight.removeAll()
		signal?.finish()
		signal = nil
		wakeNeeded = false
	}
}

/// The batches one connection writer sends, oldest first. A wake from the
/// region's signal takes every pending batch in one actor hop; the sequence ends
/// when the signal ends (a newer connection, removal or shutdown) or the
/// connection's generation is no longer current. Cancelling the writer ends its
/// iteration; the backlog stays with the region.
package struct DERPOutboundBatches: AsyncSequence, Sendable {
	let signal: AsyncStream<Void>
	let take: @Sendable () async -> [[DERPDatagram]]?

	package struct AsyncIterator: AsyncIteratorProtocol {
		var signal: AsyncStream<Void>.AsyncIterator
		let take: @Sendable () async -> [[DERPDatagram]]?
		var pending: [[DERPDatagram]] = []
		var index = 0

		package mutating func next() async -> [DERPDatagram]? {
			while index == pending.count {
				// Releasing the written hand-off lets the backlog reuse its buffer.
				pending = []
				guard await signal.next(isolation: #isolation) != nil, let batches = await take() else { return nil }
				pending = batches
				index = 0
			}
			defer { index += 1 }
			return pending[index]
		}
	}

	package func makeAsyncIterator() -> AsyncIterator {
		AsyncIterator(signal: signal.makeAsyncIterator(), take: take)
	}
}
