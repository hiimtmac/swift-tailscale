// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tailscale

extension StreamChannel {
	func read0() {
		guard !state.value.closed, !state.value.inputClosed else { return }
		state.value.readPending = true
		scheduleRead()
	}

	func scheduleRead() {
		guard
			state.value.active,
			!state.value.inputClosed,
			state.value.readPending || state.value.readingToEOF,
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

	/// The peer's EOF closes a channel that does not allow half-closure. A socket
	/// has already handed flushed writes to TCP when it reads EOF; this pump may
	/// still hold them, such as NIOSSL's final close_notify (NS1). Send
	/// them and FIN through the output close, which then closes the channel;
	/// unflushed writes fail as they would on close.
	private func closeAfterFlushedWrites() {
		while state.value.writes.count > state.value.flushed, let write = state.value.writes.popLast() {
			state.value.pendingBytes -= write.bytes.readableBytes
			state.value.pendingCount -= 1
			write.promise?.fail(ChannelError.eof)
		}
		state.value.outputClosing = true
		updateWritability()
		scheduleWrite()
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
			} else if state.value.flushed > 0 || state.value.inFlight != nil {
				closeAfterFlushedWrites()
			} else {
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
