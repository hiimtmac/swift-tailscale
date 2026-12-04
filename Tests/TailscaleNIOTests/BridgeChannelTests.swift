// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import Synchronization
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleNIO
@Suite("TCP bridge channel contract", .timeLimit(.minutes(1)))
struct BridgeChannelTests {
	@Test("Hard byte limit closes only the offending connection and fails every pending write")
	func byteLimit() async throws(any Error) {
		try await withChannel(limits: .init(pendingWriteBytes: 8)) { channel in
			let first = channel.write(ByteBuffer(bytes: [1, 2, 3, 4]))
			let second = channel.write(ByteBuffer(bytes: [5, 6, 7, 8]))
			#expect(try await channel.eventLoop.submit { channel.state.value.pendingBytes }.get() == 8)
			#expect(!channel.isWritable)
			let excess = channel.write(ByteBuffer(bytes: [9]))
			for future in [first, second, excess] {
				await #expect(throws: BridgeError.writeLimitExceeded) { try await future.get() }
			}
			try await channel.closeFuture.get()
			#expect(!channel.isActive)
			#expect(try await channel.eventLoop.submit { channel.state.value.pendingBytes }.get() == 0)
		}
	}

	@Test("Empty writes are bounded by count; unsupported outbound data fails without a trap")
	func countAndType() async throws(any Error) {
		try await withChannel(limits: .init(pendingWriteCount: 2)) { channel in
			let first = channel.write(ByteBuffer())
			let second = channel.write(ByteBuffer())
			let excess = channel.write(ByteBuffer())
			for future in [first, second, excess] {
				await #expect(throws: BridgeError.writeLimitExceeded) { try await future.get() }
			}
		}
		try await withChannel { channel in
			await #expect(throws: BridgeError.unsupportedOutboundType) { try await channel.write(42).get() }
		}
	}

	@Test("Failed setup removes handlers and breaks ownership before activation")
	func failedSetupCleanup() async throws(any Error) {
		let probe = RemovalProbe()
		try await withChannel { channel in
			try await channel.eventLoop.submit {
				try channel.pipeline.syncOperations.addHandler(probe)
			}.get()
			#expect(!channel.isActive)
			await channel.stop()
			#expect(probe.removed.withLock { $0 } == 1)
			await channel.stop()
			#expect(probe.removed.withLock { $0 } == 1)
		}
	}

	@Test("Auto-read and half-close options retain values; socket-only operations fail explicitly")
	func options() async throws(any Error) {
		try await withChannel { channel in
			try await channel.setOption(ChannelOptions.autoRead, value: false).get()
			#expect(try await channel.getOption(ChannelOptions.autoRead).get() == false)
			#expect(try await channel.getOption(ChannelOptions.allowRemoteHalfClosure).get())
			try await channel.eventLoop.submit {
				let options = try #require(channel.syncOptions)
				#expect(try options.getOption(ChannelOptions.allowRemoteHalfClosure))
				try options.setOption(ChannelOptions.allowRemoteHalfClosure, value: false)
			}.get()
			#expect(try await channel.getOption(ChannelOptions.allowRemoteHalfClosure).get() == false)
			await #expect(throws: ChannelError.operationUnsupported) {
				try await channel.connect(to: channel.remoteAddress!).get()
			}
			await #expect(throws: ChannelError.operationUnsupported) {
				try await channel.getOption(ChannelOptions.socketOption(.so_reuseaddr)).get()
			}
		}
	}

	@Test("A handler closing during registration prevents activation")
	func rejectedRegistration() async throws(any Error) {
		let probe = RegistrationCloseProbe()
		try await withChannel { channel in
			try await channel.eventLoop.submit {
				try channel.pipeline.syncOperations.addHandler(probe)
				channel.activate()
			}.get()
			try await channel.closeFuture.get()
			#expect(!channel.isActive)
			#expect(probe.activations.withLock { $0 } == 0)
		}
	}

	@Test("Tiny slices cannot retain large backing storage, and writes preserve COW snapshots")
	func writeStorage() async throws(any Error) {
		try await withChannel { channel in
			var original = ByteBuffer(repeating: 7, count: 1_048_576)
			let slice = original.getSlice(at: 17, length: 4)!
			channel.write(slice, promise: nil)
			original.setInteger(UInt8(9), at: 17)
			try await channel.eventLoop.submit {
				let stored = channel.state.value.writes.first!.bytes
				#expect(stored.storageCapacity <= 64)
				#expect(Array(stored.readableBytesView) == [7, 7, 7, 7])
			}.get()
		}
	}

	@Test("Closing before pumps start discards buffered write handoffs")
	func abandonedWrite() async throws(any Error) {
		try await withChannel { channel in
			let write: EventLoopFuture<Void> = channel.writeAndFlush(ByteBuffer(repeating: 17, count: 65_536))
			await channel.stop()
			await #expect(throws: ChannelError.ioOnClosedChannel) { try await write.get() }
			let retained = try await channel.eventLoop.submit { channel.state.value.writeHandoff.hasPending }.get()
			#expect(!retained, "Closed channel retained pending payload storage")
		}
	}

	@Test("Scope exit bypasses a protocol handler that holds graceful close")
	func forcedScopeCleanup() async throws(any Error) {
		let probe = HeldCloseProbe()
		try await withChannel { channel in
			try await channel.eventLoop.submit {
				try channel.pipeline.syncOperations.addHandler(probe)
				channel.activate()
			}.get()
			await channel.stop()
			#expect(!channel.isActive)
			#expect(probe.intercepted.withLock { $0 } == 0)
			#expect(probe.removed.withLock { $0 } == 1)
		}
	}

	private func withChannel(
		limits: TCPChannelBridge.Limits = .init(),
		body: @Sendable (StreamChannel) async throws(any Error) -> Void
	) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		let channel = try StreamChannel(
			eventLoop: loops.next(),
			local: .init(address: IPAddress("100.64.0.1"), port: 80),
			remote: .init(address: IPAddress("100.64.0.2"), port: 12345),
			limits: limits
		)
		do {
			try await body(channel)
		} catch {
			await channel.stop()
			do { try await loops.shutdownGracefully() } catch { Issue.record(error) }
			throw error
		}
		await channel.stop()
		try await loops.shutdownGracefully()
	}
}

private final class RemovalProbe: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	let removed = Mutex(0)

	func handlerRemoved(context: ChannelHandlerContext) {
		removed.withLock { $0 += 1 }
	}
}

private final class RegistrationCloseProbe: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	let activations = Mutex(0)

	func channelRegistered(context: ChannelHandlerContext) {
		context.close(promise: nil)
	}

	func channelActive(context: ChannelHandlerContext) {
		activations.withLock { $0 += 1 }
		context.fireChannelActive()
	}
}

private final class HeldCloseProbe: ChannelOutboundHandler, Sendable {
	typealias OutboundIn = ByteBuffer
	let intercepted = Mutex(0)
	let removed = Mutex(0)

	func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		intercepted.withLock { $0 += 1 }
		promise?.fail(IntegrationProbeError.external("protocol close remains pending"))
	}

	func handlerRemoved(context: ChannelHandlerContext) {
		removed.withLock { $0 += 1 }
	}
}
