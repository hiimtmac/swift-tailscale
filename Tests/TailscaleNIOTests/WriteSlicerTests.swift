// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
@testable @_spi(AdapterSupport) import TailscaleNIO
import Testing

@Suite("Bridge write slicer half-close")
struct WriteSlicerTests {
	@Test("An output close sends unflushed writes first, then half-closes once", arguments: [false, true])
	func unflushedBeforeHalfClose(blocked: Bool) throws(any Error) {
		let (channel, recorder) = try makeChannel()
		defer { _ = try? channel.finish(acceptAlreadyClosed: true) }
		if blocked { channel.isWritable = false }
		var written = false
		channel.write(ByteBuffer(string: "abcdefgh")).assumeIsolated().whenSuccess { written = true }
		var closes = 0
		channel.close(mode: .output).assumeIsolated().whenSuccess { closes += 1 }
		channel.close(mode: .output).assumeIsolated().whenSuccess { closes += 1 }
		if blocked {
			#expect(recorder.bytes.isEmpty && recorder.outputCloses == 0)
			channel.isWritable = true
			channel.pipeline.fireChannelWritabilityChanged()
		}
		channel.embeddedEventLoop.run()
		#expect(recorder.bytes == Array("abcdefgh".utf8))
		#expect(recorder.outputCloses == 1)
		#expect(recorder.outputCloseAfterBytes)
		#expect(written)
		#expect(closes == 2)
	}

	@Test("A write after the output closes fails without reaching the transport", arguments: [false, true])
	func writeAfterHalfClose(heldBack: Bool) throws(any Error) {
		let (channel, recorder) = try makeChannel()
		defer { _ = try? channel.finish(acceptAlreadyClosed: true) }
		if heldBack { channel.write(ByteBuffer(string: "head"), promise: nil) }
		channel.close(mode: .output, promise: nil)
		var failure: (any Error)?
		channel.writeAndFlush(ByteBuffer(string: "late")).assumeIsolated().whenFailure { failure = $0 }
		channel.embeddedEventLoop.run()
		#expect(failure as? ChannelError == .outputClosed)
		#expect(recorder.bytes == (heldBack ? Array("head".utf8) : []))
		#expect(recorder.outputCloses == 1)
	}

	@Test("A small write passes through while nothing is held, and later writes keep their order")
	func smallWritePassesThrough() throws(any Error) {
		let (channel, recorder) = try makeChannel()
		defer { _ = try? channel.finish(acceptAlreadyClosed: true) }
		channel.write(ByteBuffer(string: "ab"), promise: nil)
		#expect(recorder.bytes == Array("ab".utf8))
		channel.write(ByteBuffer(string: "cdefg"), promise: nil)
		channel.write(ByteBuffer(string: "h"), promise: nil)
		#expect(recorder.bytes == Array("ab".utf8))
		#expect(recorder.flushes == 0)
		channel.flush()
		#expect(recorder.bytes == Array("abcdefgh".utf8))
		#expect(recorder.flushes == 1)
	}

	@Test("A write that passes through is flushed by the next flush")
	func passedThroughWriteIsFlushed() throws(any Error) {
		let (channel, recorder) = try makeChannel()
		defer { _ = try? channel.finish(acceptAlreadyClosed: true) }
		channel.writeAndFlush(ByteBuffer(string: "ab"), promise: nil)
		#expect(recorder.bytes == Array("ab".utf8))
		#expect(recorder.flushes == 1)
	}

	@Test("Removal resolves a write and half-close made after the channel went inactive")
	func lateCloseResolvedOnRemoval() throws(any Error) {
		let (channel, _) = try makeChannel()
		channel.isWritable = false
		var written: Result<Void, any Error>?
		var closed: Result<Void, any Error>?
		// As TLS does while handling channelInactive: an alert, then a half-close.
		try channel.pipeline.syncOperations.addHandler(
			WriteOnInactive(written: { written = $0 }, closed: { closed = $0 })
		)
		channel._channelCore.close0(error: ChannelError.ioOnClosedChannel, mode: .all, promise: nil)
		channel.embeddedEventLoop.run()
		// Unresolved promises would leave `nil` here, which does not throw.
		#expect(throws: ChannelError.ioOnClosedChannel) { try written?.get() }
		#expect(throws: ChannelError.ioOnClosedChannel) { try closed?.get() }
		_ = try? channel.finish(acceptAlreadyClosed: true)
	}

	private func makeChannel() throws(any Error) -> (EmbeddedChannel, TransportRecorder) {
		let channel = EmbeddedChannel()
		let recorder = TransportRecorder()
		try channel.pipeline.syncOperations.addHandlers([recorder, WriteSlicer(sliceBytes: 3)])
		return (channel, recorder)
	}
}

/// Writes and half-closes from channelInactive, as a TLS handler sends its alert.
private final class WriteOnInactive: ChannelInboundHandler {
	typealias InboundIn = ByteBuffer
	typealias OutboundOut = ByteBuffer
	private let written: (Result<Void, any Error>) -> Void
	private let closed: (Result<Void, any Error>) -> Void

	init(
		written: @escaping (Result<Void, any Error>) -> Void,
		closed: @escaping (Result<Void, any Error>) -> Void
	) {
		self.written = written
		self.closed = closed
	}

	func channelInactive(context: ChannelHandlerContext) {
		let write = context.eventLoop.makePromise(of: Void.self)
		write.futureResult.assumeIsolated().whenComplete(written)
		context.writeAndFlush(wrapOutboundOut(ByteBuffer(string: "alert")), promise: write)
		let close = context.eventLoop.makePromise(of: Void.self)
		close.futureResult.assumeIsolated().whenComplete(closed)
		context.close(mode: .output, promise: close)
		context.fireChannelInactive()
	}
}

/// Stands in for the bridge: accepts writes and output closes and records their order.
private final class TransportRecorder: ChannelOutboundHandler {
	typealias OutboundIn = ByteBuffer
	private(set) var bytes: [UInt8] = []
	private(set) var outputCloses = 0
	private(set) var outputCloseAfterBytes = true
	private(set) var flushes = 0

	func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
		if outputCloses > 0 { outputCloseAfterBytes = false }
		bytes += Array(buffer: unwrapOutboundIn(data))
		promise?.succeed()
	}

	func flush(context: ChannelHandlerContext) {
		flushes += 1
		context.flush()
	}

	func close(context: ChannelHandlerContext, mode: CloseMode, promise: EventLoopPromise<Void>?) {
		guard mode == .output else { return context.close(mode: mode, promise: promise) }
		outputCloses += 1
		promise?.succeed()
	}
}
