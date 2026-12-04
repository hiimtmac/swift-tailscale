// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleNIO
@Suite("TCP bridge flow control and joined cancellation", .timeLimit(.minutes(1)))
struct BridgeIOTests {
	@Test("Write completion bounds a fast async producer while TCP is stalled")
	func boundedProducer() async throws(any Error) {
		let produced = Mutex(0)
		let (started, signal) = AsyncStream<any Channel>.makeStream(bufferingPolicy: .bufferingNewest(1))
		try await BridgeConnectionFixture.withPair { stream, loop in
			defer { signal.finish() }
			try await TCPChannelBridge(limits: .init(pendingWriteBytes: 65_536)).withChannel(
				stream: stream,
				on: loop,
				setup: BridgeConnectionFixture.setup,
				body: { connection in
					try await connection.executeThenClose { _, writer in
						for index in 0..<512 {
							produced.withLock { $0 += 1 }
							if index == 4 { signal.yield(connection.channel) }
							try await writer.write(ByteBuffer(repeating: UInt8(truncatingIfNeeded: index), count: 8192))
							try await connection.channel.flushAndWaitForWrites()
						}
						writer.finish()
						try await connection.channel.closeFuture.get()
					}
				}
			)
		} client: { stream in
			try await stream.finishSending()
			var notification = started.makeAsyncIterator()
			let channel = try #require(await notification.next()) as! StreamChannel
			while try await channel.eventLoop.submit({ channel.state.value.inFlight == nil }).get() {
				await Task.yield()
			}
			try await channel.eventLoop.submit {
				#expect(channel.state.value.pendingBytes <= 8192)
				#expect(produced.withLock { $0 } == 5)
			}.get()
			var count = 0
			while let bytes = try await stream.receive(maximumLength: 4093) {
				#expect(
					bytes.enumerated().allSatisfy {
						$0.element == UInt8(truncatingIfNeeded: (count + $0.offset) / 8192)
					}
				)
				count += bytes.count
			}
			#expect(count == 4_194_304)
		}
	}

	@Test("A stalled TCP reader applies backpressure and resumes with every byte before EOF")
	func slowReader() async throws(any Error) {
		let (pressure, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		try await BridgeConnectionFixture.withPair { stream, loop in
			try await TCPChannelBridge().withChannel(
				stream: stream,
				on: loop,
				setup: { channel in
					channel.eventLoop.makeCompletedFuture {
						try channel.pipeline.syncOperations.addHandler(BridgePressureProbe(pressure: signal))
						return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(
							wrappingChannelSynchronously: channel,
							configuration: .init(isOutboundHalfClosureEnabled: true)
						)
					}
				},
				body: { connection in
					try await connection.executeThenClose { _, _ in
						for index in 0..<8 {
							var buffer = ByteBuffer()
							for part in 0..<8 {
								buffer.writeRepeatingByte(UInt8(index * 8 + part), count: 16_384)
							}
							try await connection.channel.writeAndFlush(buffer).get()
						}
						try await connection.channel.close(mode: .output).get()
						try await connection.channel.closeFuture.get()
					}
				}
			)
		} client: { stream in
			try await stream.finishSending()
			var notification = pressure.makeAsyncIterator()
			#expect(await notification.next() != nil)
			var count = 0
			while let bytes = try await stream.receive(maximumLength: 997) {
				#expect(bytes.enumerated().allSatisfy { $0.element == UInt8((count + $0.offset) / 16_384) })
				count += bytes.count
			}
			#expect(count == 1_048_576)
		}
	}

	@Test("Framework inbound demand bounds prefetched bytes while the application is stalled")
	func slowConsumer() async throws(any Error) {
		let (pressure, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		let probe = BridgePressureProbe(pressure: signal, inboundThreshold: 10)
		try await BridgeConnectionFixture.withPair { stream, loop in
			try await TCPChannelBridge(limits: .init(readChunkBytes: 1024)).withChannel(
				stream: stream,
				on: loop,
				setup: { channel in
					channel.eventLoop.makeCompletedFuture {
						try channel.pipeline.syncOperations.addHandler(probe)
						return try NIOAsyncChannel<ByteBuffer, ByteBuffer>(
							wrappingChannelSynchronously: channel,
							configuration: .init(isOutboundHalfClosureEnabled: true)
						)
					}
				},
				body: { connection in
					var notification = pressure.makeAsyncIterator()
					#expect(await notification.next() != nil)
					// A loop barrier observes demand after channelReadComplete, without
					// sleeping or relying on throughput to infer a byte bound.
					try await loop.submit {
						let channel = connection.channel as! StreamChannel
						#expect(!channel.state.value.readPending)
						#expect(probe.bytes.withLock { $0 } <= 11_264)
					}.get()
					try await connection.executeThenClose { inbound, writer in
						var count = 0
						for try await buffer in inbound {
							#expect(buffer.readableBytesView.allSatisfy { $0 == 43 })
							count += buffer.readableBytes
						}
						#expect(count == 262_144)
						try await writer.write(ByteBuffer(bytes: [99]))
						writer.finish()
						try await connection.channel.closeFuture.get()
					}
				}
			)
		} client: { stream throws(NodeError) in
			try await stream.writeAll(Array(repeating: 43, count: 262_144))
			try await stream.finishSending()
			#expect(try await stream.receive() == [99])
			#expect(try await stream.receive() == nil)
		}
	}

	// A cancelled inbound iterator ends NIOAsyncChannel's inbound stream, after
	// which it never requests another read. Hummingbird 2.29.0 reaches this by
	// cancelling an unread request body; NIO sockets still observe the peer's EOF.
	@Test("Flushed writes still reach the peer when its EOF closes a channel without half-closure")
	func flushedWritesBeforeEOFClose() async throws(any Error) {
		let total = 262_144
		let (queued, signal) = AsyncStream<any Channel>.makeStream(bufferingPolicy: .bufferingNewest(1))
		defer { signal.finish() }
		try await BridgeConnectionFixture.withPair { stream, loop in
			try await TCPChannelBridge().withChannel(
				stream: stream,
				on: loop,
				setup: { channel in
					channel.eventLoop.makeCompletedFuture {
						// As NS1's TLSShutdownObserver leaves it once the application closes.
						try channel.syncOptions!.setOption(ChannelOptions.allowRemoteHalfClosure, value: false)
						return channel
					}
				},
				body: { channel in
					// Like NIOSSL's close_notify: flushed while the peer's FIN is on its way.
					for index in 0..<(total / 16_384) {
						channel.write(ByteBuffer(repeating: UInt8(index), count: 16_384), promise: nil)
					}
					channel.flush()
					signal.yield(channel)
					try await channel.closeFuture.get()
				}
			)
		} client: { stream in
			var notification = queued.makeAsyncIterator()
			let channel = try #require(await notification.next()) as! StreamChannel
			// TCP stalls with most writes still queued in the bridge.
			while try await channel.eventLoop.submit({ channel.state.value.inFlight == nil }).get() {
				await Task.yield()
			}
			try await stream.finishSending()
			var count = 0
			while let bytes = try await stream.receive(maximumLength: 4093) {
				#expect(bytes.enumerated().allSatisfy { $0.element == UInt8((count + $0.offset) / 16_384) })
				count += bytes.count
			}
			#expect(count == total)
		}
	}

	@Test("A pipeline that stops reading still observes the peer's EOF and closes")
	func eofAfterReadsStop() async throws(any Error) {
		let (stopped, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		defer { signal.finish() }
		try await BridgeConnectionFixture.withPair { stream, loop in
			try await TCPChannelBridge().withChannel(
				stream: stream,
				on: loop,
				setup: BridgeConnectionFixture.setup,
				body: { connection in
					try await connection.executeThenClose { inbound, writer in
						await withTaskGroup { group in
							group.addTask {
								var iterator = inbound.makeAsyncIterator()
								_ = try? await iterator.next()
							}
							group.cancelAll()
						}
						signal.yield(())
						writer.finish()
						try await connection.channel.closeFuture.get()
					}
				}
			)
		} client: { stream in
			var notification = stopped.makeAsyncIterator()
			#expect(await notification.next() != nil)
			try await stream.writeAll(Array(repeating: 7, count: 4096))
			try await stream.finishSending()
			#expect(try await stream.receive() == nil)
		}
	}
}
