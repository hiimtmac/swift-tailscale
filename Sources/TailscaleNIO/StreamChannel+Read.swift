// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tailscale

extension StreamChannel {
	func read0() {
		guard !state.value.closed, !state.value.inputClosed else { return }
		state.value.readPending = true
		state.value.readDemanded = true
		scheduleRead()
	}

	func scheduleRead() {
		guard
			state.value.active,
			!state.value.inputClosed,
			state.value.readPending || (state.value.readingToEOF && state.value.readDemanded),
			!state.value.readInFlight
		else { return }
		state.value.readPending = false
		state.value.readInFlight = true
		state.value.readHandoff.publish(())
	}

	func receive(from receiver: TCPStreamReceiver) async {
		do {
			// The outer optional is "nothing to deliver"; a delivered nil is EOF.
			var delivery: ByteBuffer?? = nil
			while await nextRead(delivering: delivery) {
				delivery = nil
				guard !Task.isCancelled, isActive else { break }
				delivery = try await .some(receiver.receiveByteBuffer(maximumLength: limits.readChunkBytes))
			}
		} catch {
			if !Task.isCancelled { eventLoop.execute { self.fail(error) } }
		}
		// Join the final delivery/failure callback before the owning scope ends.
		await joinEventLoopCallbacks()
	}

	/// A NIO socket learns of the peer's FIN or reset even while reads are paused,
	/// then reads through to EOF. A pipeline that stops reading for good, as
	/// `NIOAsyncChannel` does after a cancelled inbound iterator, otherwise never
	/// sees EOF and the channel never closes.
	func watchPeerClose(from receiver: TCPStreamReceiver) async {
		do { try await receiver.waitForPeerClose() } catch { return }
		await withCheckedContinuation { continuation in
			eventLoop.execute {
				if !self.state.value.closed, !self.state.value.inputClosed {
					self.state.value.readingToEOF = true
					self.scheduleRead()
				}
				continuation.resume()
			}
		}
	}

	/// Delivers the previous chunk and waits for the next read permit in one
	/// event-loop callback. False once the channel stops reading or the pump is cancelled.
	private func nextRead(delivering delivery: ByteBuffer??) async -> Bool {
		await withTaskCancellationHandler {
			await withCheckedContinuation { (continuation: CheckedContinuation<Void?, Never>) in
				eventLoop.execute {
					if let delivery { self.deliver(delivery) }
					self.state.value.readHandoff.wait(continuation)
				}
			}
		} onCancel: {
			eventLoop.execute { self.state.value.readHandoff.stop() }
		} != nil
	}

	private func deliver(_ bytes: ByteBuffer?) {
		state.value.readInFlight = false
		guard !state.value.closed, !state.value.inputClosed else { return }
		guard let bytes else {
			state.value.inputClosed = true
			state.value.readHandoff.stop()
			if state.value.allowRemoteHalfClosure {
				pipeline.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
				if state.value.outputClosed { close0(error: ChannelError.eof, mode: .all, promise: nil) }
			} else {
				// As on a socket, flushed writes still reach the peer after this close.
				close0(error: ChannelError.eof, mode: .all, promise: nil)
			}
			return
		}
		pipeline.fireChannelRead(bytes)
		pipeline.fireChannelReadComplete()
		// Start at the pipeline tail so framework backpressure handlers can
		// suppress the next read. Never bypass their demand with read0 here.
		if state.value.autoRead { pipeline.read() }
		scheduleRead()
	}
}
