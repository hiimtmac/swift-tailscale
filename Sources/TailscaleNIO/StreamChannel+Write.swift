// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DequeModule
import NIOCore
import Synchronization
import Tailscale

extension StreamChannel {
	func write0(
		_ data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		guard !state.value.closed && !state.value.outputClosing else {
			promise?.fail(ChannelError.outputClosed)
			return
		}
		let buffer: ByteBuffer
		if let value = tryUnwrapData(data, as: ByteBuffer.self) {
			buffer = value
		} else if let value = tryUnwrapData(data, as: IOData.self), case .byteBuffer(let bytes) = value {
			buffer = bytes
		} else {
			promise?.fail(BridgeError.unsupportedOutboundType)
			fail(BridgeError.unsupportedOutboundType)
			return
		}
		guard buffer.readableBytes <= limits.pendingWriteBytes - state.value.pendingBytes,
			state.value.pendingCount < limits.pendingWriteCount
		else {
			promise?.fail(BridgeError.writeLimitExceeded)
			fail(BridgeError.writeLimitExceeded)
			return
		}
		// Full compact buffers can retain NIO's COW storage. Compact sparse or
		// oversized slices so a tiny write cannot retain an arbitrary allocation.
		// NIO rounds new capacity to a power of two; retained backing capacity is
		// bounded by twice the payload bytes plus 64 bytes per pending write.
		let owned: ByteBuffer
		if buffer.readableBytes == 0 {
			owned = ByteBuffer()
		} else if buffer.storageCapacity <= 64
			|| buffer.storageCapacity - buffer.readableBytes <= buffer.readableBytes
		{
			owned = buffer
		} else {
			var copy = allocator.buffer(capacity: buffer.readableBytes)
			copy.writeImmutableBuffer(buffer)
			owned = copy
		}
		state.value.writes.append(.init(bytes: owned, promise: promise))
		state.value.pendingBytes += buffer.readableBytes
		state.value.pendingCount += 1
		updateWritability()
	}

	func flush0() {
		guard !state.value.closed else { return }
		state.value.flushed = state.value.writes.count
		scheduleWrite()
	}

	func scheduleWrite() {
		guard !state.value.writerBusy else { return }
		let action = nextWrite()
		if case .idle = action { return }
		state.value.writerBusy = true
		state.value.writeHandoff.publish(action)
	}

	func updateWritability() {
		let wasWritable = isWritable
		let writable: Bool
		if state.value.closed || state.value.outputClosing {
			writable = false
		} else if wasWritable {
			writable =
				state.value.pendingBytes < min(state.value.watermarks.high, limits.pendingWriteBytes)
				&& state.value.pendingCount < limits.pendingWriteCount
		} else {
			writable =
				state.value.pendingBytes <= state.value.watermarks.low
				&& state.value.pendingCount < limits.pendingWriteCount
		}
		queries.withLock { $0.writable = writable }
		if writable != wasWritable { pipeline.fireChannelWritabilityChanged() }
	}

	func send(using sender: TCPStreamSender) async {
		do {
			var completed = false
			writeLoop: while let action = await nextWrite(completing: completed) {
				completed = false
				guard !Task.isCancelled, isActive else { break }
				switch action {
				case .write(let write):
					try await sender.writeAll(write.bytes)
					completed = true
				case .finish:
					try await sender.finishSending()
					eventLoop.execute { self.finishedSending() }
					break writeLoop
				case .stop:
					break writeLoop
				case .idle:
					preconditionFailure("Idle is never a published write action")
				}
			}
		} catch {
			if !Task.isCancelled { eventLoop.execute { self.fail(error) } }
		}
		// Join the final completion/failure callback, even during cancellation.
		await joinEventLoopCallbacks()
	}

	/// Completes the previous write and waits for the next action in one
	/// event-loop callback. Nil once the channel stops or the pump is cancelled.
	private func nextWrite(completing completed: Bool) async -> StreamChannelState.WriteAction? {
		await withTaskCancellationHandler {
			await withCheckedContinuation {
				(continuation: CheckedContinuation<StreamChannelState.WriteAction?, Never>) in
				eventLoop.execute {
					if completed {
						self.completedWrite()
						self.scheduleWrite()
					}
					self.state.value.writeHandoff.wait(continuation)
				}
			}
		} onCancel: {
			eventLoop.execute { self.state.value.writeHandoff.stop() }
		}
	}

	private func nextWrite() -> StreamChannelState.WriteAction {
		guard !state.value.closed else { return .idle }
		guard state.value.flushed > 0 else {
			return state.value.outputClosing && !state.value.outputClosed && state.value.pendingCount == 0
				? .finish : .idle
		}
		let write = state.value.writes.popFirst()!
		state.value.flushed -= 1
		state.value.inFlight = write
		return .write(write)
	}

	private func completedWrite() {
		state.value.writerBusy = false
		guard let write = state.value.inFlight else { return }
		state.value.inFlight = nil
		state.value.pendingBytes -= write.bytes.readableBytes
		state.value.pendingCount -= 1
		write.promise?.succeed(())
		updateWritability()
	}

	private func finishedSending() {
		state.value.writerBusy = false
		guard !state.value.closed else { return }
		state.value.outputClosed = true
		let promise = state.value.outputClosePromise
		state.value.outputClosePromise = nil
		pipeline.fireUserInboundEventTriggered(ChannelEvent.outputClosed)
		promise?.succeed(())
		if state.value.inputClosed { close0(error: ChannelError.eof, mode: .all, promise: nil) }
	}
}
