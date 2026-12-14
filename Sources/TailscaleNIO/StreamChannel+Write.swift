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
			fail(BridgeError.unsupportedOutboundType, failing: promise)
			return
		}
		guard buffer.readableBytes <= limits.pendingWriteBytes - state.value.pendingBytes,
			state.value.pendingCount < limits.pendingWriteCount
		else {
			fail(BridgeError.writeLimitExceeded, failing: promise)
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
		guard !state.value.writerBusy, let action = nextWrite() else { return }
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
			// Equal watermarks (NIO allows them) leave one threshold: recovering
			// at `low` itself would report writable at the level that just stopped it.
			let marks = state.value.watermarks
			writable =
				state.value.pendingBytes <= min(marks.low, marks.high - 1)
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
		// Writes complete in queue order: every write before the first one TCP
		// did not fully accept succeeds, and that write and every later one fail,
		// including empty barriers, which would otherwise report a gap as sent.
		var firstIncomplete = remaining.endIndex
		handoff: for (index, (write, start)) in remaining.enumerated() {
			var position = start
			while position < write.bytes.readableBytes {
				let accepted: Int
				do {
					accepted = try await sender.writeAvailable(write.bytes, from: position)
				} catch {
					accepted = 0
				}
				guard accepted > 0 else {
					firstIncomplete = index
					break handoff
				}
				position += accepted
			}
		}
		guard !remaining.isEmpty else { return }
		let writes = remaining.map(\.write)
		eventLoop.execute { [firstIncomplete] in
			for write in writes[..<firstIncomplete] { write.promise?.succeed(()) }
			for write in writes[firstIncomplete...] { write.promise?.fail(ChannelError.ioOnClosedChannel) }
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

	/// The pump's next action, or nil when there is none.
	private func nextWrite() -> StreamChannelState.WriteAction? {
		// A closed channel keeps sending the writes flushed before the close.
		guard !state.value.aborted else { return nil }
		guard state.value.flushed > 0 else {
			return !state.value.closed && state.value.outputClosing && !state.value.outputClosed
				&& state.value.pendingCount == 0 ? .finish : nil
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
