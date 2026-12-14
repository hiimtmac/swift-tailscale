// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

/// Owned outbound bytes. Completion belongs to the transport driver after its
/// asynchronous write, so enqueue/flush alone cannot report a successful send.
struct BrowserChannelWrite: Sendable {
	fileprivate let owner: ObjectIdentifier
	let id: UInt64
	let bytes: ByteBuffer
}

enum BrowserChannelError: Error, Equatable {
	case closed
	case unsupported
	case bufferLimit
	case pipeline
}

/// Socket-free NIO boundary for the browser client. Its state is
/// checked Sendable without unchecked annotations. Callbacks run outside locks.
final class BrowserByteChannel<C: Clock<Duration>>: Channel, ChannelCore {
	private struct Pending: Sendable {
		let write: BrowserChannelWrite
		let promise: EventLoopPromise<Void>?
	}

	private struct State {
		var pipeline: ChannelPipeline?
		var open = true
		var registered = false
		var active = false
		var nextID: UInt64 = 0
		var pending: [Pending] = []
		var flushed: [Pending] = []
		var inFlight: Pending?
		var queuedBytes = 0
		var error: BrowserChannelError?

		/// Writes held by the channel, including the one the transport is sending.
		var writeCount: Int { pending.count + flushed.count + (inFlight == nil ? 0 : 1) }
	}

	let loop: BrowserEventLoop<C>
	let allocator = ByteBufferAllocator()
	// Inner TLS uses the actual userspace TCP destination for peer validation.
	let remoteAddress: SocketAddress?
	private let state = Mutex(State())
	private let closePromise: EventLoopPromise<Void>
	private let maximumBufferedBytes: Int
	private let highWaterBytes: Int
	private let maximumWrites: Int

	init(
		loop: BrowserEventLoop<C>,
		remoteAddress: SocketAddress? = nil,
		maximumBufferedBytes: Int = 1_048_576,
		highWaterBytes: Int = 131_072,
		maximumWrites: Int = 1024
	) {
		precondition(maximumBufferedBytes > 0 && highWaterBytes > 0 && maximumWrites > 0)
		precondition(highWaterBytes <= maximumBufferedBytes)
		self.loop = loop
		self.remoteAddress = remoteAddress
		self.maximumBufferedBytes = maximumBufferedBytes
		self.highWaterBytes = highWaterBytes
		self.maximumWrites = maximumWrites
		closePromise = loop.makePromise()
		state.withLock { $0.pipeline = ChannelPipeline(channel: self) }
	}

	var eventLoop: any EventLoop { loop }
	var closeFuture: EventLoopFuture<Void> { closePromise.futureResult }
	var pipeline: ChannelPipeline { state.withLock { $0.pipeline! } }
	var localAddress: SocketAddress? { nil }
	var parent: any Channel? { nil }
	var _channelCore: any ChannelCore { self }
	var isActive: Bool { state.withLock { $0.active } }
	/// Writable while one more write is admitted by count and the queued bytes
	/// are below the high water mark, so a writer that respects writability
	/// never meets the hard write-count limit.
	var isWritable: Bool {
		state.withLock { $0.open && $0.queuedBytes < highWaterBytes && $0.writeCount < maximumWrites }
	}
	var queuedBytes: Int { state.withLock { $0.queuedBytes } }

	func checkError() throws(BrowserChannelError) {
		if let error = state.withLock({ $0.error }) { throw error }
	}

	func activate() {
		registerAlreadyConfigured0(promise: nil)
	}

	func receive(_ bytes: ByteBuffer) throws(BrowserChannelError) {
		guard isActive else { throw .closed }
		pipeline.syncOperations.fireChannelRead(NIOAny(bytes))
		pipeline.syncOperations.fireChannelReadComplete()
		try checkError()
	}

	func takeOutbound() -> BrowserChannelWrite? {
		state.withLock { state in
			guard state.open, state.inFlight == nil, !state.flushed.isEmpty else { return nil }
			let pending = state.flushed.removeFirst()
			state.inFlight = pending
			return pending.write
		}
	}

	func completeOutbound(_ write: BrowserChannelWrite) {
		guard write.owner == ObjectIdentifier(self) else { return }
		let wasWritable = isWritable
		let pending = state.withLock { state in
			guard let pending = state.inFlight, pending.write.id == write.id else { return Pending?.none }
			state.inFlight = nil
			state.queuedBytes -= pending.write.bytes.readableBytes
			return pending
		}
		pending?.promise?.succeed(())
		if wasWritable != isWritable { pipeline.syncOperations.fireChannelWritabilityChanged() }
	}

	func stop() {
		close0(error: BrowserChannelError.closed, mode: .all, promise: nil)
		loop.run()
	}

	func setOption<Option: ChannelOption>(
		_ option: Option,
		value: Option.Value
	) -> EventLoopFuture<Void> {
		guard state.withLock({ $0.open }) else { return loop.makeFailedFuture(BrowserChannelError.closed) }
		if option is ChannelOptions.Types.AutoReadOption, let value = value as? Bool, value {
			return loop.makeSucceededVoidFuture()
		}
		return loop.makeFailedFuture(BrowserChannelError.unsupported)
	}

	func getOption<Option: ChannelOption>(_ option: Option) -> EventLoopFuture<Option.Value> {
		guard state.withLock({ $0.open }) else { return loop.makeFailedFuture(BrowserChannelError.closed) }
		if option is ChannelOptions.Types.AutoReadOption, let value = true as? Option.Value {
			return loop.makeSucceededFuture(value)
		}
		return loop.makeFailedFuture(BrowserChannelError.unsupported)
	}

	func localAddress0() throws(BrowserChannelError) -> SocketAddress { throw .unsupported }
	func remoteAddress0() throws(BrowserChannelError) -> SocketAddress {
		guard let remoteAddress else { throw .unsupported }
		return remoteAddress
	}
	func bind0(
		to address: SocketAddress,
		promise: EventLoopPromise<Void>?
	) {
		promise?.fail(BrowserChannelError.unsupported)
	}
	func connect0(
		to address: SocketAddress,
		promise: EventLoopPromise<Void>?
	) {
		registerAlreadyConfigured0(promise: promise)
	}

	func register0(promise: EventLoopPromise<Void>?) {
		let accepted = state.withLock { state in
			guard state.open, !state.registered else { return false }
			state.registered = true
			return true
		}
		guard accepted else { promise?.fail(BrowserChannelError.closed); return }
		pipeline.syncOperations.fireChannelRegistered()
		promise?.succeed(())
	}

	func registerAlreadyConfigured0(promise: EventLoopPromise<Void>?) {
		if !state.withLock({ $0.registered }) { register0(promise: nil) }
		let accepted = state.withLock { state in
			guard state.open, !state.active else { return false }
			state.active = true
			return true
		}
		guard accepted else { promise?.fail(BrowserChannelError.closed); return }
		pipeline.syncOperations.fireChannelActive()
		promise?.succeed(())
	}

	func write0(
		_ data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		guard let bytes = tryUnwrapData(data, as: ByteBuffer.self) else {
			promise?.fail(BrowserChannelError.unsupported)
			errorCaught0(error: BrowserChannelError.unsupported)
			return
		}
		let wasWritable = isWritable
		let error: BrowserChannelError? = state.withLock { state in
			guard state.open else { return .closed }
			guard bytes.readableBytes <= maximumBufferedBytes - state.queuedBytes,
				state.writeCount < maximumWrites
			else { return .bufferLimit }
			state.pending.append(
				Pending(
					write: .init(owner: ObjectIdentifier(self), id: state.nextID, bytes: bytes),
					promise: promise
				)
			)
			state.nextID += 1
			state.queuedBytes += bytes.readableBytes
			return nil
		}
		if let error {
			promise?.fail(error)
			errorCaught0(error: error)
		} else if wasWritable != isWritable {
			pipeline.syncOperations.fireChannelWritabilityChanged()
		}
	}

	func flush0() {
		state.withLock { state in
			state.flushed.append(contentsOf: state.pending)
			state.pending.removeAll(keepingCapacity: true)
		}
	}

	func read0() {}

	func close0(
		error: any Error,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		guard mode == .all else { promise?.fail(BrowserChannelError.unsupported); return }
		let snapshot = state.withLock { state -> (Bool, Bool, [Pending])? in
			guard state.open else { return nil }
			state.open = false
			let result = (
				state.active, state.registered, state.pending + state.flushed + (state.inFlight.map { [$0] } ?? [])
			)
			state.active = false
			state.pending.removeAll()
			state.flushed.removeAll()
			state.inFlight = nil
			state.queuedBytes = 0
			return result
		}
		guard let (active, registered, writes) = snapshot else { promise?.fail(BrowserChannelError.closed); return }
		for write in writes { write.promise?.fail(error) }
		if active { pipeline.syncOperations.fireChannelInactive() }
		if registered { pipeline.syncOperations.fireChannelUnregistered() }
		loop.execute {
			self.removeHandlers(pipeline: self.pipeline)
			self.closePromise.succeed(())
			promise?.succeed(())
		}
	}

	func triggerUserOutboundEvent0(
		_ event: Any,
		promise: EventLoopPromise<Void>?
	) {
		promise?.fail(BrowserChannelError.unsupported)
	}

	func channelRead0(_ data: NIOAny) { errorCaught0(error: BrowserChannelError.unsupported) }

	func errorCaught0(error: any Error) {
		state.withLock { if $0.error == nil { $0.error = error as? BrowserChannelError ?? .pipeline } }
		close0(error: error, mode: .all, promise: nil)
	}
}
