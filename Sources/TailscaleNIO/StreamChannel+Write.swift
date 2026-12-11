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
		// The write being sent and how many of its bytes TCP has accepted.
		var current: StreamChannelState.Write?
		var offset = 0
		do {
			var completed = false
			writeLoop: while let action = await nextWrite(completing: completed) {
				completed = false
				current = nil
				offset = 0
				if case .write(let write) = action { current = write }
				guard !Task.isCancelled, !queries.withLock({ $0.aborted }) else { break }
				switch action {
				case .write(let write):
					try await sender.writeAll(write.bytes, offset: &offset)
					current = nil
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
		await handOffFlushedWrites(using: sender, current: current, offset: offset)
		// Join the final completion/failure callback, even during cancellation.
		await joinEventLoopCallbacks()
	}

	/// The scope is ending, so the stream's owner is about to release the socket,
	/// which sends its transmit ring and FIN like a kernel closing a socket.
	/// Hand flushed writes the pump has not sent to that ring, as far as it has
	/// room now, without waiting for the peer. Writes that do not fit fail, as
	/// writes still queued in NIO do when a socket closes with a full buffer.
	private func handOffFlushedWrites(
		using sender: TCPStreamSender,
		current: StreamChannelState.Write?,
		offset: Int
	) async {
		let (inFlight, flushed) = await withCheckedContinuation { continuation in
			eventLoop.execute { continuation.resume(returning: self.takeFlushedWrites()) }
		}
		var remaining: [(write: StreamChannelState.Write, offset: Int)] = []
		// An abort has already failed the write in flight and cleared it.
		if let inFlight { remaining.append((inFlight, current == nil ? 0 : offset)) }
		remaining += flushed.map { ($0, 0) }
		var sent: [StreamChannelState.Write] = []
		var unsent: [StreamChannelState.Write] = []
		var full = false
		for (write, start) in remaining {
			var position = start
			// Never send a later write after a gap.
			while !full, position < write.bytes.readableBytes {
				do {
					let accepted = try await sender.writeAvailable(write.bytes, from: position)
					if accepted == 0 { full = true }
					position += accepted
				} catch {
					full = true
				}
			}
			if position == write.bytes.readableBytes {
				sent.append(write)
			} else {
				full = true
				unsent.append(write)
			}
		}
		guard !sent.isEmpty || !unsent.isEmpty else { return }
		eventLoop.execute { [sent, unsent] in
			for write in sent { write.promise?.succeed(()) }
			for write in unsent { write.promise?.fail(ChannelError.ioOnClosedChannel) }
		}
	}

	/// Removes the write in flight and the flushed writes left by a close that
	/// keeps them; an abort has already failed and removed them.
	private func takeFlushedWrites() -> (inFlight: StreamChannelState.Write?, flushed: [StreamChannelState.Write]) {
		state.value.writerBusy = false
		state.value.writeHandoff.stop()
		let inFlight = state.value.inFlight
		state.value.inFlight = nil
		var flushed: [StreamChannelState.Write] = []
		while state.value.flushed > 0, let write = state.value.writes.popFirst() {
			state.value.flushed -= 1
			flushed.append(write)
		}
		// Unflushed writes remain only while the channel is open.
		while let write = state.value.writes.popFirst() { write.promise?.fail(ChannelError.ioOnClosedChannel) }
		state.value.pendingBytes = 0
		state.value.pendingCount = 0
		return (inFlight, flushed)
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
		// A closed channel keeps sending the writes flushed before the close.
		guard !state.value.aborted else { return .idle }
		guard state.value.flushed > 0 else {
			return !state.value.closed && state.value.outputClosing && !state.value.outputClosed
				&& state.value.pendingCount == 0 ? .finish : .idle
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
