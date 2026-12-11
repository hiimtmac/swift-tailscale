// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

/// Shared between the NIO event loop and the structured socket owner.
final class UDPWriteFailure: Sendable {
	let error = Mutex<UDPRecoveryError?>(nil)
}

/// NIO's async writer omits write promises. A closing datagram write failure
/// consequently appears as normal inbound EOF, losing the errno required to
/// decide whether to rebind. Observe completion without changing backpressure.
///
/// A fatal write error closes the channel and fails every pending write with that
/// error, so one observed write per flush suffices: any failing write precedes
/// the flush's last write, which is still pending. Holding that last write until
/// `flush` replaces a promise and callback per datagram.
/// Mixed groups conservatively attribute EINVAL/EIO to GSO until the group
/// completes. Successful completion retires that evidence; ordinary later
/// groups retain their terminal-error policy.
final class UDPWriteFailureObserver: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	private let failure: UDPWriteFailure
	private let offload: UDPSegmentationOffload
	private var held: NIOAny?
	/// The observed channel, so completion callbacks capture only this handler:
	/// a lone class capture needs no closure context allocation.
	private var channel: any Channel?
	private var unobservedSegmentation = false
	private var pendingSegmentedGroups = 0

	init(
		failure: UDPWriteFailure,
		offload: UDPSegmentationOffload = .shared
	) {
		self.failure = failure
		self.offload = offload
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		forwardHeld(context, observed: false)
		if unwrapOutboundIn(data).metadata?.segmentSize != nil { unobservedSegmentation = true }
		if let promise {
			observe(promise)
			context.write(data, promise: promise)
		} else {
			held = data
		}
	}

	func flush(context: ChannelHandlerContext) {
		forwardHeld(context, observed: true)
		context.flush()
	}

	func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		// Unflushed writes still reach NIO, which fails them on close as before.
		forwardHeld(context, observed: true)
		context.close(mode: mode, promise: promise)
	}

	func handlerAdded(context: ChannelHandlerContext) {
		channel = context.channel
	}

	func handlerRemoved(context: ChannelHandlerContext) {
		forwardHeld(context, observed: true)
		// The channel retains its pipeline and so this handler; NIO removes
		// handlers only after failing the pending writes on close.
		channel = nil
	}

	private func forwardHeld(
		_ context: ChannelHandlerContext,
		observed: Bool
	) {
		guard let data = held else { return }
		held = nil
		guard observed else {
			context.write(data, promise: nil)
			return
		}
		let promise = context.eventLoop.makePromise(of: Void.self)
		observe(promise)
		context.write(data, promise: promise)
	}

	private func observe(_ completion: EventLoopPromise<Void>) {
		let segmented = unobservedSegmentation
		unobservedSegmentation = false
		// Completions run on this event loop. Capturing only `self` saves the
		// closure context allocation per flush that a NIOLoopBound, the channel
		// and the flag together cost.
		let isolated = completion.futureResult.assumeIsolated()
		if segmented {
			pendingSegmentedGroups += 1
			isolated.whenComplete { [self] result in
				if case .failure(let error) = result { recordClosingError(error) }
				pendingSegmentedGroups -= 1
			}
		} else {
			isolated.whenComplete { [self] result in
				if case .failure(let error) = result { recordClosingError(error) }
			}
		}
	}

	private func recordClosingError(
		_ error: any Error
	) {
		// NIO transitions to inactive before failing pending writes on close.
		// Active-socket per-datagram failures must not taint a later shutdown.
		guard let channel, !channel.isActive else { return }
		failure.error.withLock { value in
			guard value == nil else { return }
			let reason = UDPRecoveryError(error)
			// A closing error fails every pending group. Its first callback can
			// belong to a raw write preceding the rejected segmented write.
			// Another socket may already have disabled the shared policy while
			// this socket still had GSO writes queued: both must recover.
			if reason.rejectsSegmentationOffload,
				pendingSegmentedGroups > 0 || unobservedSegmentation
			{
				offload.disable()
				value = .segmentationRejected
			} else {
				value = reason
			}
		}
	}
}
