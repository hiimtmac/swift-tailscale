// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Synchronization
import Testing

@testable import TunnelIO

import PlatformLibc

@Suite("UDP segmentation failure classification", .timeLimit(.minutes(1)))
struct UDPOffloadFailureTests {
	private static let address = try! SocketAddress(ipAddress: "127.0.0.1", port: 41641)

	@Test("Every outstanding segmented socket can fall back after the shared switch is disabled")
	func sharedPolicy() async throws {
		let policy = UDPSegmentationOffload(enabled: true)
		for code in [EINVAL, EIO] {
			let failure = try await Self.failure(policy: policy, code: code, segmented: true)
			#expect(failure == .segmentationRejected)
			#expect(!policy.enabled)
		}
	}

	@Test("An ordinary write error stays terminal even if GSO succeeded earlier", arguments: [false, true])
	func ordinaryWrite(_ previousSegmentation: Bool) async throws {
		let policy = UDPSegmentationOffload(enabled: true)
		let failure = try await Self.failure(
			policy: policy,
			code: EINVAL,
			segmented: false,
			previousSegmentation: previousSegmentation
		)
		#expect(failure == .system(EINVAL))
		#expect(policy.enabled)
	}

	@Test("A raw write's promise observes a pending segmented write in the same flush")
	func rawBatchTail() async throws {
		let policy = UDPSegmentationOffload(enabled: true)
		let failure = try await Self.failure(policy: policy, code: EIO, segmented: true, rawTail: true)
		#expect(failure == .segmentationRejected)
	}

	@Test("The first failed raw group sees segmentation queued in a later flush")
	func earlierRawGroup() async throws {
		let policy = UDPSegmentationOffload(enabled: true)
		let failure = try await Self.failure(policy: policy, code: EIO, segmented: true, rawHeadFlush: true)
		#expect(failure == .segmentationRejected)
	}

	private static func failure(
		policy: UDPSegmentationOffload,
		code: Int32,
		segmented: Bool,
		previousSegmentation: Bool = false,
		rawTail: Bool = false,
		rawHeadFlush: Bool = false
	) async throws -> UDPRecoveryError? {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: address).get()
		let failure = UDPWriteFailure()
		try await channel.testingEventLoop.executeInContext {
			try channel.pipeline.syncOperations.addHandlers(
				OffloadWriteFailure(code: code, flushes: rawHeadFlush ? 2 : 1),
				UDPWriteFailureObserver(failure: failure, offload: policy)
			)
		}
		if previousSegmentation {
			try await channel.writeAndFlush(datagram(segmented: true, failing: false)).get()
		}
		if rawHeadFlush {
			channel.writeAndFlush(datagram(segmented: false, failing: false), promise: nil)
		}
		// No promise on the first write, as with NIO's async writer. Only the
		// flush tail is observed; GSO metadata belongs to the earlier write.
		if rawTail {
			channel.write(datagram(segmented: segmented, failing: true), promise: nil)
		}
		do {
			try await channel.writeAndFlush(datagram(segmented: segmented && !rawTail, failing: true)).get()
			Issue.record("Injected write failure was not reported")
		} catch {
			#expect(UDPRecoveryError(error) == .system(code))
		}
		#expect(!channel.isActive)
		return failure.error.withLock { $0 }
	}

	private static func datagram(
		segmented: Bool,
		failing: Bool
	) -> UDPDriver.Datagram {
		.init(
			remoteAddress: address,
			data: ByteBuffer(string: failing ? "fail" : "pass"),
			metadata: segmented ? .init(ecnState: .transportNotCapable, packetInfo: nil, segmentSize: 2) : nil
		)
	}
}

/// Completes an entire flush together, as NIO fails all remaining writes on a
/// fatal datagram error. Successful flushes must retire their GSO bookkeeping.
private final class OffloadWriteFailure: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	let code: Int32
	private var failing = false
	private var pending: [EventLoopPromise<Void>] = []
	private var flushes: Int

	init(
		code: Int32,
		flushes: Int
	) {
		self.code = code
		self.flushes = flushes
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		failing = failing || unwrapOutboundIn(data).data == ByteBuffer(string: "fail")
		if let promise { pending.append(promise) }
	}

	func flush(context: ChannelHandlerContext) {
		flushes -= 1
		guard flushes <= 0 else { return }
		let promises = pending
		pending.removeAll()
		if failing {
			context.close(promise: nil)
			for promise in promises { promise.fail(IOError(errnoCode: code, reason: "offload rejection")) }
		} else {
			for promise in promises { promise.succeed() }
		}
	}
}
