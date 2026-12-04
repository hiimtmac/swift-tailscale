// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import InMemoryLogging
import Logging
import NIOCore
import NIOEmbedded
import Synchronization
import Testing

@testable import Control

@Suite("Control close-operation ownership", .timeLimit(.minutes(1)))
struct ControlCleanupTests {
	@Test("Cancellation observes close-operation failure even when closeFuture succeeds")
	func closeResult() async throws {
		let record = CloseRecord()
		let channel = try await Self.channel(record: record)
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		try attempt.register(channel)
		attempt.cancel()
		attempt.cancel()
		await attempt.join(channel)
		#expect(record.state.withLock { $0.observedPromise })
		#expect(record.state.withLock { $0.closeCalls } == 1)
		#expect(record.state.withLock { $0.failures } == [.close])
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("Primary failure survives a distinct close failure")
	func primaryFailure() async throws {
		let record = CloseRecord()
		let channel = try await Self.channel(record: record)
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		await #expect(throws: RegistrationError.httpStatus(403)) {
			try await attempt.withChannel(channel) { () async throws in
				throw RegistrationError.httpStatus(403)
			}
		}
		#expect(record.state.withLock { $0.failures } == [.close])
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("A close failure after a successful operation reaches both caller and reporter")
	func closeOnlyFailure() async throws {
		let record = CloseRecord()
		let channel = try await Self.channel(record: record)
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		await #expect(throws: RegistrationError.transport) {
			try await attempt.withChannel(channel) { 42 }
		}
		#expect(record.state.withLock { $0.failures } == [.close])
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("Late DNS candidates report close failure after cancellation")
	func lateRegistration() async throws {
		let record = CloseRecord()
		let channel = try await Self.channel(record: record)
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		attempt.cancel()
		#expect(throws: RegistrationError.cancelled) { try attempt.register(channel) }
		await attempt.join(channel)
		#expect(record.state.withLock { $0.failures } == [.close])
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("An already closed channel is ordinary cleanup")
	func alreadyClosed() async throws {
		let record = CloseRecord()
		let channel = NIOAsyncTestingChannel()
		try await channel.close()
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		await #expect(throws: RegistrationError.invalidResponse) {
			try await attempt.withChannel(channel) { () async throws in
				throw RegistrationError.invalidResponse
			}
		}
		#expect(record.state.withLock { $0.failures.isEmpty })
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("An already closed channel preserves a successful operation")
	func alreadyClosedSuccess() async throws {
		let record = CloseRecord()
		let channel = NIOAsyncTestingChannel()
		try await channel.close()
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		let value = try await attempt.withChannel(channel) { 42 }
		#expect(value == 42)
		#expect(record.state.withLock { $0.failures.isEmpty })
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("Cancellation during cleanup joins closure and preserves the initiating failure")
	func cancellationDuringClose() async throws {
		let record = CloseRecord()
		let loop = NIOAsyncTestingEventLoop()
		let release = loop.makePromise(of: Void.self)
		let (events, entered) = AsyncStream<Void>.makeStream()
		let channel = try await Self.channel(
			record: record,
			loop: loop,
			release: release.futureResult,
			entered: entered
		)
		let attempt = ControlConnectionAttempt(onCleanupError: record.report)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: RegistrationError.httpStatus(403)) {
					try await attempt.withChannel(channel) { () async throws in
						throw RegistrationError.httpStatus(403)
					}
				}
				#expect(!channel.isActive)
				#expect(record.state.withLock { $0.failures } == [.close])
			}
			var iterator = events.makeAsyncIterator()
			#expect(await iterator.next() != nil)
			group.cancelAll()
			release.succeed(())
		}
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("The lifecycle's configured logger receives native cleanup errors")
	func ownerLogging() async throws {
		let logs = InMemoryLogHandler()
		let owner = ControlLifecycle(
			request: MapRequest(),
			logger: Logger(label: "test", factory: { _ in logs })
		)
		let record = CloseRecord()
		let channel = try await Self.channel(record: record)
		let attempt = owner.connectionAttempt()
		try attempt.register(channel)
		attempt.cancel()
		await attempt.join(channel)
		#expect(logs.entries.filter { $0.level == .info && $0.message == "Control channel cleanup failed" }.count == 1)
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("A lifecycle created without a logger uses the creating task's logger")
	func taskLocalLogging() async throws {
		let logs = InMemoryLogHandler()
		// The failure is reported after the binding scope ends.
		let owner = withLogger(Logger(label: "test", factory: { _ in logs })) { _ in
			ControlLifecycle(request: MapRequest())
		}
		let record = CloseRecord()
		let channel = try await Self.channel(record: record)
		let attempt = owner.connectionAttempt()
		try attempt.register(channel)
		attempt.cancel()
		await attempt.join(channel)
		#expect(logs.entries.filter { $0.message == "Control channel cleanup failed" }.count == 1)
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	private static func channel(
		record: CloseRecord,
		loop: NIOAsyncTestingEventLoop = NIOAsyncTestingEventLoop(),
		release: EventLoopFuture<Void>? = nil,
		entered: AsyncStream<Void>.Continuation? = nil
	) async throws -> NIOAsyncTestingChannel {
		let channel = NIOAsyncTestingChannel(loop: loop)
		try await channel.testingEventLoop.executeInContext {
			try channel.pipeline.syncOperations.addHandler(
				FailedClose(record: record, release: release, entered: entered)
			)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		return channel
	}

	private final class CloseRecord: Sendable {
		struct State {
			var observedPromise = false
			var closeCalls = 0
			var failures: [Failure] = []
		}
		let state = Mutex(State())

		func report(_ error: any Error) {
			guard let error = error as? Failure else {
				Issue.record("Unexpected cleanup failure: \(error)")
				return
			}
			state.withLock { $0.failures.append(error) }
		}
	}

	private enum Failure: Error, Equatable { case close }

	private final class FailedClose: ChannelDuplexHandler {
		typealias InboundIn = ByteBuffer
		typealias OutboundIn = ByteBuffer
		let record: CloseRecord
		let release: EventLoopFuture<Void>?
		let entered: AsyncStream<Void>.Continuation?

		init(
			record: CloseRecord,
			release: EventLoopFuture<Void>?,
			entered: AsyncStream<Void>.Continuation?
		) {
			self.record = record
			self.release = release
			self.entered = entered
		}

		func close(
			context: ChannelHandlerContext,
			mode: CloseMode,
			promise: EventLoopPromise<Void>?
		) {
			record.state.withLock {
				$0.observedPromise = promise != nil
				$0.closeCalls += 1
			}
			// Model NIO's OS close-failure contract: closeFuture still succeeds.
			if let release {
				let bound = NIOLoopBound(context, eventLoop: context.eventLoop)
				entered?.yield(())
				release.whenSuccess {
					promise?.fail(Failure.close)
					bound.value.close(mode: mode, promise: nil)
				}
			} else {
				promise?.fail(Failure.close)
				context.close(mode: mode, promise: nil)
			}
		}

		func errorCaught(
			context: ChannelHandlerContext,
			error: any Error
		) {
			// Native upgrade/Noise handlers close on an injected pipeline error.
			// Cancellation must start the observed close before such a side effect.
			context.close(promise: nil)
		}
	}
}
