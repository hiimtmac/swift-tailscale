// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DequeModule
import NIOCore
import Synchronization
import Tailscale

/// All protocol mutations run on the NIO event loop. NIOLoopBoundBox checks
/// that executor at runtime; Mutex only publishes thread-safe Channel queries.
/// No borrowed stream or independently running task is stored in this object.
/// NIO requires Channel/ChannelCore conformers to be reference types; this is
/// the protocol endpoint, not a reference-counted replacement for the TCP owner.
final class StreamChannel: Channel, ChannelCore, Sendable {
	let eventLoop: any EventLoop
	let allocator = ByteBufferAllocator()
	let localAddress: SocketAddress?
	let remoteAddress: SocketAddress?
	let parent: any Channel? = nil
	let limits: TCPChannelBridge.Limits
	let state: NIOLoopBoundBox<StreamChannelState>
	let closePromise: EventLoopPromise<Void>
	let pipelineStorage = Mutex<ChannelPipeline?>(nil)
	let queries = Mutex(Queries())

	struct Queries {
		var active = false
		var writable = true
		var aborted = false
		var failure: any Error?
	}

	init(
		eventLoop: any EventLoop,
		local: SocketEndpoint,
		remote: SocketEndpoint,
		limits: TCPChannelBridge.Limits,
		includeAddressHost: Bool = false
	) throws(any Error) {
		self.eventLoop = eventLoop
		self.localAddress = try local.nioAddress(includingHost: includeAddressHost)
		self.remoteAddress = try remote.nioAddress(includingHost: includeAddressHost)
		self.limits = limits
		var state = StreamChannelState()
		state.watermarks = TCPChannelBridge.Limits.writeBufferWaterMark(high: min(65_536, limits.pendingWriteBytes))
		self.state = .makeBoxSendingValue(state, eventLoop: eventLoop)
		self.closePromise = eventLoop.makePromise()
		// The bounded loop handoffs avoid per-chunk future/continuation round trips,
		// which allocated on every chunk.
	}

	var pipeline: ChannelPipeline {
		pipelineStorage.withLock {
			if let pipeline = $0 { return pipeline }
			let pipeline = ChannelPipeline(channel: self)
			$0 = pipeline
			return pipeline
		}
	}

	var closeFuture: EventLoopFuture<Void> { closePromise.futureResult }
	var isActive: Bool { queries.withLock { $0.active } }
	var isWritable: Bool { queries.withLock { $0.writable } }
	var failure: any Error? { queries.withLock { $0.failure } }
	var _channelCore: any ChannelCore { self }

	func localAddress0() throws(ChannelError) -> SocketAddress {
		guard let localAddress else { throw .unknownLocalAddress }
		return localAddress
	}

	func remoteAddress0() throws(ChannelError) -> SocketAddress {
		guard let remoteAddress else { throw .ioOnClosedChannel }
		return remoteAddress
	}

	func activate() {
		guard !state.value.closed, !state.value.active else { return }
		register0(promise: nil)
		// A registered handler may synchronously reject this connection.
		guard !state.value.closed else { return }
		state.value.active = true
		queries.withLock { $0.active = true }
		pipeline.fireChannelActive()
		if state.value.autoRead { pipeline.read() }
		scheduleRead()
	}

	func register0(promise: EventLoopPromise<Void>?) {
		guard !state.value.closed else {
			promise?.fail(ChannelError.ioOnClosedChannel)
			return
		}
		if !state.value.registered {
			state.value.registered = true
			pipeline.fireChannelRegistered()
		}
		promise?.succeed(())
	}

	func registerAlreadyConfigured0(promise: EventLoopPromise<Void>?) {
		guard !state.value.closed else {
			promise?.fail(ChannelError.ioOnClosedChannel)
			return
		}
		activate()
		promise?.succeed(())
	}

	func bind0(
		to: SocketAddress,
		promise: EventLoopPromise<Void>?
	) {
		promise?.fail(ChannelError.operationUnsupported)
	}

	func connect0(
		to: SocketAddress,
		promise: EventLoopPromise<Void>?
	) {
		promise?.fail(ChannelError.operationUnsupported)
	}

	func triggerUserOutboundEvent0(
		_ event: Any,
		promise: EventLoopPromise<Void>?
	) {
		if event is StreamWriteBarrier {
			// A zero-byte write is ordered after preceding framework output and
			// completes only when the writer pump has drained those bytes to TCP.
			write0(NIOAny(ByteBuffer()), promise: promise)
			flush0()
			return
		}
		promise?.fail(ChannelError.operationUnsupported)
	}

	func channelRead0(_ data: NIOAny) {
		// Discard events forwarded past the last consumer, as a socket channel
		// does. The framework owns any decoded-message buffering.
	}

	func errorCaught0(error: any Error) {
		queries.withLock { if $0.failure == nil { $0.failure = error } }
		close0(error: error, mode: .all, promise: nil)
	}

	/// Aborts after a transport failure or a rejected write, failing `promise`
	/// (the rejected write's) first. The abort is decided before any callback
	/// runs, so a handler that closes the channel from the error, or from the
	/// promise's callback, still discards the queued writes instead of keeping
	/// them as an ordinary close would.
	func fail(
		_ error: any Error,
		failing promise: EventLoopPromise<Void>? = nil
	) {
		guard !state.value.closed else {
			promise?.fail(error)
			return
		}
		state.value.aborting = true
		queries.withLock { if $0.failure == nil { $0.failure = error } }
		promise?.fail(error)
		pipeline.fireErrorCaught(error)
		abort(error: error, promise: nil)
	}

	func close0(
		error: any Error,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		guard !state.value.closed else {
			promise?.fail(ChannelError.alreadyClosed)
			return
		}
		switch mode {
		case .input:
			guard !state.value.inputClosed else {
				promise?.fail(ChannelError.inputClosed)
				return
			}
			state.value.inputClosed = true
			state.value.readHandoff.stop()
			pipeline.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
			promise?.succeed(())
			if state.value.outputClosed { close0(error: error, mode: .all, promise: nil) }
		case .output:
			guard !state.value.outputClosing else {
				promise?.fail(ChannelError.outputClosed)
				return
			}
			state.value.outputClosing = true
			state.value.outputClosePromise = promise
			updateWritability()
			flush0()
		case .all:
			// Like a socket close: flushed writes already belong to TCP and stay
			// with the write pump, which hands them on; unflushed writes fail.
			// Before activation no pump runs and nothing has reached TCP.
			finishClose(error: error, keepingFlushed: state.value.active && !state.value.aborting, promise: promise)
		}
	}

	/// Closes without handing flushed writes to TCP, after a transport failure,
	/// a write-limit violation or a failed setup.
	func abort(
		error: any Error,
		promise: EventLoopPromise<Void>?
	) {
		guard !state.value.closed else {
			promise?.fail(ChannelError.alreadyClosed)
			return
		}
		finishClose(error: error, keepingFlushed: false, promise: promise)
	}

	private func finishClose(
		error: any Error,
		keepingFlushed: Bool,
		promise: EventLoopPromise<Void>?
	) {
		state.value.closed = true
		state.value.aborted = !keepingFlushed
		let wasActive = state.value.active
		let wasRegistered = state.value.registered
		state.value.active = false
		queries.withLock {
			$0.active = false; $0.writable = false; $0.aborted = !keepingFlushed
		}
		state.value.readHandoff.stop()
		if keepingFlushed {
			while state.value.writes.count > state.value.flushed, let write = state.value.writes.popLast() {
				state.value.pendingBytes -= write.bytes.readableBytes
				state.value.pendingCount -= 1
				write.promise?.fail(error)
			}
		} else {
			failWrites(error: error)
		}
		let outputClose = state.value.outputClosePromise
		state.value.outputClosePromise = nil
		outputClose?.fail(error)
		if wasActive { pipeline.fireChannelInactive() }
		if wasRegistered { pipeline.fireChannelUnregistered() }
		// Defer teardown until the current pipeline call unwinds. This also
		// breaks pipeline/channel ownership on failed setup before activation.
		eventLoop.execute {
			self.removeHandlers(pipeline: self.pipeline)
			self.closePromise.succeed(())
			promise?.succeed(())
		}
	}

	private func failWrites(error: any Error) {
		// Dropping an unconsumed handoff keeps failed setup from retaining payloads.
		state.value.writeHandoff.stop()
		let inFlight = state.value.inFlight
		state.value.inFlight = nil
		inFlight?.promise?.fail(error)
		while let write = state.value.writes.popFirst() { write.promise?.fail(error) }
		state.value.flushed = 0
		state.value.pendingBytes = 0
		state.value.pendingCount = 0
	}

	/// Scope exit closes the channel core directly, bypassing protocol-level
	/// graceful shutdown: a TLS handler or a stalled writer must not retain the
	/// borrowed TCP owner. Flushed writes stay with the write pump, whose final
	/// handoff never waits.
	func requestStop() {
		eventLoop.execute { self.close0(error: ChannelError.ioOnClosedChannel, mode: .all, promise: nil) }
	}

	func stop() async {
		requestStop()
		await waitForClose()
	}

	/// Setup failed before the pumps started, so nothing hands writes on. A
	/// close during setup, before activation, has already failed every write.
	func abortSetup() async {
		eventLoop.execute {
			if !self.state.value.closed { self.abort(error: ChannelError.ioOnClosedChannel, promise: nil) }
		}
		await waitForClose()
	}

	private func waitForClose() async {
		do { try await closeFuture.get() } catch {
			preconditionFailure("Channel closeFuture must never fail: \(error)")
		}
	}
}
