// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
@testable @_spi(AdapterSupport) import TailscaleNIO
import Testing

@Suite("Bridge close-drain lifetime")
struct CloseDrainTests {
	@Test("Deadline releases the handler while a downstream completion is still held", arguments: [false, true])
	func deadlineReleasesHandler(halfClosed: Bool) throws(any Error) {
		let (channel, held) = try makeChannel()
		weak let drain: CloseDrain? = try channel.pipeline.syncOperations.handler(type: CloseDrain.self)
		defer { cleanUp(channel, held) }
		if halfClosed { channel.close(mode: .output, promise: nil) }
		var closed = false
		channel.close().assumeIsolated().whenSuccess { closed = true }
		channel.embeddedEventLoop.advanceTime(by: .milliseconds(9))
		#expect(!closed)
		channel.embeddedEventLoop.advanceTime(by: .milliseconds(1))
		#expect(closed)
		#expect(held.fullCloses == 1)
		#expect(drain == nil)
		// A delayed downstream result must neither retain the handler nor close twice.
		held.complete(.success(()))
		channel.embeddedEventLoop.run()
		#expect(held.fullCloses == 1)
	}

	@Test("Successful and failed drains close once and release the handler", arguments: [false, true], [false, true])
	func completedDrain(fails: Bool, halfClosed: Bool) throws(any Error) {
		let (channel, held) = try makeChannel()
		weak let drain: CloseDrain? = try channel.pipeline.syncOperations.handler(type: CloseDrain.self)
		defer { cleanUp(channel, held) }
		channel.writeAndFlush(ByteBuffer(string: "response"), promise: nil)
		if halfClosed { channel.close(mode: .output, promise: nil) }
		var closed = false
		channel.close().assumeIsolated().whenSuccess { closed = true }
		#expect(held.writes == (halfClosed ? 1 : 2))  // A half-close replaces the empty barrier.
		#expect(!closed)
		held.complete(fails ? .failure(ChannelError.ioOnClosedChannel) : .success(()))
		channel.embeddedEventLoop.run()
		#expect(closed)
		#expect(drain == nil)
		channel.embeddedEventLoop.advanceTime(by: .milliseconds(10))
		#expect(held.fullCloses == 1)
	}

	@Test("External abort completes pending closes and releases the handler", arguments: [false, true])
	func externalAbort(halfClosed: Bool) throws(any Error) {
		let (channel, held) = try makeChannel()
		weak let drain: CloseDrain? = try channel.pipeline.syncOperations.handler(type: CloseDrain.self)
		defer { cleanUp(channel, held) }
		if halfClosed { channel.close(mode: .output, promise: nil) }
		var closeResult: Result<Void, any Error>?
		channel.close().assumeIsolated().whenComplete { closeResult = $0 }
		// Model bridge scope exit: the core aborts independently of graceful close.
		channel._channelCore.close0(error: ChannelError.ioOnClosedChannel, mode: .all, promise: nil)
		channel.embeddedEventLoop.run()
		#expect(closeResult != nil)
		#expect(drain == nil)
		channel.embeddedEventLoop.advanceTime(by: .milliseconds(10))
		#expect(held.fullCloses == 0)
	}

	@Test("Repeated full closes share one drain and complete every caller")
	func repeatedClose() throws(any Error) {
		let (channel, held) = try makeChannel()
		defer { cleanUp(channel, held) }
		var completions = 0
		channel.close().assumeIsolated().whenSuccess { completions += 1 }
		channel.close().assumeIsolated().whenSuccess { completions += 1 }
		#expect(held.writes == 1)
		#expect(completions == 0)
		held.complete(.success(()))
		channel.embeddedEventLoop.run()
		#expect(completions == 2)
		#expect(held.fullCloses == 1)
	}

	@Test("A protocol close during channelInactive cannot retain an unwritable pipeline")
	func closeDuringInactive() throws(any Error) {
		let channel = EmbeddedChannel()
		try channel.pipeline.syncOperations.addHandlers([
			WriteSlicer(sliceBytes: 1024), CloseDrain(timeout: .milliseconds(10)), CloseWhenInactive(),
		])
		weak let drain: CloseDrain? = try channel.pipeline.syncOperations.handler(type: CloseDrain.self)
		channel.isWritable = false
		channel._channelCore.close0(error: ChannelError.ioOnClosedChannel, mode: .all, promise: nil)
		channel.embeddedEventLoop.run()
		#expect(drain == nil)
		channel.embeddedEventLoop.advanceTime(by: .milliseconds(10))
		#expect(drain == nil)
		_ = try channel.finish(acceptAlreadyClosed: true)
	}

	private func makeChannel() throws(any Error) -> (EmbeddedChannel, HeldDrainWrites) {
		let channel = EmbeddedChannel()
		let held = HeldDrainWrites()
		try channel.pipeline.syncOperations.addHandlers([held, CloseDrain(timeout: .milliseconds(10))])
		return (channel, held)
	}

	private func cleanUp(_ channel: EmbeddedChannel, _ held: HeldDrainWrites) {
		held.complete(.failure(ChannelError.ioOnClosedChannel))
		channel.embeddedEventLoop.advanceTime(by: .milliseconds(10))
		_ = try? channel.finish(acceptAlreadyClosed: true)
	}
}

/// Keeps transport completions pending across pipeline teardown, as a stopped writer can.
private final class HeldDrainWrites: ChannelOutboundHandler {
	typealias OutboundIn = ByteBuffer
	private var pending: [EventLoopPromise<Void>] = []
	private(set) var writes = 0
	private(set) var fullCloses = 0

	func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
		writes += 1
		if let promise { pending.append(promise) }
	}

	func close(context: ChannelHandlerContext, mode: CloseMode, promise: EventLoopPromise<Void>?) {
		if mode == .output {
			if let promise { pending.append(promise) }
		} else {
			if mode == .all { fullCloses += 1 }
			context.close(mode: mode, promise: promise)
		}
	}

	func complete(_ result: Result<Void, any Error>) {
		let pending = self.pending
		self.pending.removeAll()
		for promise in pending { promise.completeWith(result) }
	}
}

/// TLS/HTTP handlers can request a close while reacting to transport shutdown.
private final class CloseWhenInactive: ChannelInboundHandler {
	typealias InboundIn = ByteBuffer

	func channelInactive(context: ChannelHandlerContext) {
		context.close(promise: nil)
		context.fireChannelInactive()
	}
}
