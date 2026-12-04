// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Testing
import TunnelIO

import PlatformLibc

// ts_runtime::direct at b44db0da2dc2 has no original tests for its transient-I/O
// policy. These regressions retain the pinned policy and the 12.7 live reproducer.
@Suite("Direct UDP transient network recovery", .timeLimit(.minutes(1)))
struct UDPRecoveryTests {
	private static let address = try! SocketAddress(ipAddress: "0.0.0.0", port: 51821)

	private static func socket() async throws -> (NIOAsyncTestingChannel, UDPDriver.Socket) {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: address).get()
		channel.localAddress = address
		let socket = try await channel.testingEventLoop.executeInContext {
			try UDPDriver.wrap(channel)
		}
		return (channel, socket)
	}

	private static func datagram(_ text: String) -> UDPDriver.Datagram {
		.init(remoteAddress: address, data: ByteBuffer(string: text))
	}

	@Test("Batch publication preserves order and empty batches do not wait", arguments: [1, 16])
	func batchOrdering(_ count: Int) async throws {
		let (channel, initial) = try await Self.socket()
		let socket = RecoveringUDPSocket(socket: initial, clock: PeerManualClock())
		try await socket.send(contentsOf: [])
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in } }
			}
			try await socket.send(contentsOf: (0..<count).map { Self.datagram("packet \($0)") })
			for index in 0..<count {
				let packet = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
				#expect(packet.data == ByteBuffer(string: "packet \(index)"))
			}
			group.cancelAll()
		}
		try await socket.send(contentsOf: [])
		await #expect(throws: UDPRecoveryError.closed) { try await socket.send(contentsOf: [Self.datagram("late")]) }
		#expect(!channel.isActive)
	}

	@Test("Cancelling a batch awaiting startup leaves a later batch independent")
	func cancelledStartupBatch() async throws {
		let (channel, initial) = try await Self.socket()
		let socket = RecoveringUDPSocket(socket: initial, clock: PeerManualClock())
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) {
					try await socket.send(contentsOf: [Self.datagram("cancelled"), Self.datagram("cancelled too")])
				}
			}
			group.cancelAll()
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in } }
			}
			try await socket.send(contentsOf: [Self.datagram("ready"), Self.datagram("next")])
			for text in ["ready", "next"] {
				let packet = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
				#expect(packet.data == ByteBuffer(string: text))
			}
			group.cancelAll()
		}
		#expect(!channel.isActive)
	}

	@Test("Batches reject a recovery gap and use the replacement generation")
	func batchRecovery() async throws {
		let clock = PeerManualClock()
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let (packets, received) = AsyncStream<Void>.makeStream()
		defer { received.finish() }
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { address in
			#expect(address == Self.address)
			return replacement
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in received.yield(()) } }
			}
			try await socket.send(contentsOf: [Self.datagram("before")])
			_ = try await first.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			first.pipeline.fireErrorCaught(IOError(errnoCode: ENETDOWN, reason: "batch recovery"))
			#expect(await clock.waitForSleepers(1))
			await #expect(throws: UDPRecoveryError.unavailable) {
				try await socket.send(contentsOf: [Self.datagram("gap")])
			}
			await clock.advance(by: .milliseconds(100))
			try await second.writeInbound(Self.datagram("working"))
			var iterator = packets.makeAsyncIterator()
			_ = await iterator.next()
			try await socket.send(contentsOf: [Self.datagram("after"), Self.datagram("after too")])
			for text in ["after", "after too"] {
				let packet = try await second.waitForOutboundWrite(as: UDPDriver.Datagram.self)
				#expect(packet.data == ByteBuffer(string: text))
			}
			group.cancelAll()
		}
		#expect(!first.isActive && !second.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("A reported close failure retains the original read failure")
	func closeFailure() async throws {
		let (channel, initial) = try await Self.socket()
		let socket = RecoveringUDPSocket(socket: initial, clock: PeerManualClock())
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cleanup(primary: .system(EACCES), failure: .system(EIO))) {
					try await socket.run { _ in }
				}
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await channel.testingEventLoop.executeInContext {
				try channel.pipeline.syncOperations.addHandler(FailingUDPClose(), position: .first)
			}
			channel.pipeline.fireErrorCaught(IOError(errnoCode: EACCES, reason: "read failure"))
		}
		#expect(!channel.isActive)
	}

	@Test("Missing binding and failed cleanup are both returned")
	func missingAddressCloseFailure() async throws {
		let (channel, initial) = try await Self.socket()
		channel.localAddress = nil
		try await channel.testingEventLoop.executeInContext {
			try channel.pipeline.syncOperations.addHandler(FailingUDPClose(attempts: 1), position: .first)
		}
		let socket = RecoveringUDPSocket(socket: initial, clock: PeerManualClock())
		await #expect(throws: UDPRecoveryError.cleanup(primary: .closed, failure: .system(EIO))) {
			try await socket.run { _ in }
		}
		#expect(!channel.isActive)
	}

	@Test(
		"A transient read or closing write failure rebinds the same port and resumes both directions",
		// EPERM: U4, Go magicsock shouldRebind (EDR software and firewalls).
		arguments: [ENETDOWN, ENETUNREACH, EHOSTUNREACH, ETIMEDOUT, EADDRNOTAVAIL, EPERM],
		[false, true]
	)
	func recovery(
		code: Int32,
		writeFailure: Bool
	) async throws {
		let clock = PeerManualClock()
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let (binds, bound) = AsyncStream<SocketAddress>.makeStream()
		let (packets, received) = AsyncStream<ByteBuffer>.makeStream()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { address in
			bound.yield(address)
			return replacement
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do { try await socket.run { received.yield($0.data) } } catch UDPRecoveryError.cancelled {}
			}
			group.addTask {
				try await socket.send(Self.datagram("before"))
				let before = try await first.waitForOutboundWrite(as: UDPDriver.Datagram.self)
				#expect(before.data == ByteBuffer(string: "before"))
				if writeFailure {
					try await first.testingEventLoop.executeInContext {
						try first.pipeline.syncOperations.addHandler(ClosingUDPWrite(code: code), position: .first)
					}
					try await socket.send(Self.datagram("lost"))
				} else {
					first.pipeline.fireErrorCaught(IOError(errnoCode: code, reason: "injected receive failure"))
				}
				#expect(await clock.waitForSleepers(1))
				#expect(!first.isActive)
				await #expect(throws: UDPRecoveryError.unavailable) { try await socket.send(Self.datagram("gap")) }
				await clock.advance(by: .milliseconds(100))
				var binding = binds.makeAsyncIterator()
				#expect(await binding.next() == Self.address)
				try await second.writeInbound(Self.datagram("inbound after"))
				var input = packets.makeAsyncIterator()
				#expect(await input.next() == ByteBuffer(string: "inbound after"))
				try await socket.send(Self.datagram("outbound after"))
				let after = try await second.waitForOutboundWrite(as: UDPDriver.Datagram.self)
				#expect(after.data == ByteBuffer(string: "outbound after"))
			}
			_ = try await group.next()
		}
		#expect(!second.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(
		"Every receive error rebinds the same address and resumes both directions (U5)",
		// Go v1.106.0: 254cb9a42 retries every read error; 54c415360 rebinds on EBADF/ENOTSOCK.
		arguments: [EACCES, EBADF, ENOTSOCK, ECONNREFUSED, EINVAL, EIO]
	)
	func receiveErrorRebinds(_ code: Int32) async throws {
		let clock = PeerManualClock()
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let (binds, bound) = AsyncStream<SocketAddress>.makeStream()
		let (packets, received) = AsyncStream<ByteBuffer>.makeStream()
		let (recoveries, recovered) = AsyncStream<UDPRecoveryError>.makeStream()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { address in
			bound.yield(address)
			return replacement
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do {
					try await socket.run(onRecovery: { recovered.yield($0) }) { received.yield($0.data) }
				} catch UDPRecoveryError.cancelled {}
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await first.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			first.pipeline.fireErrorCaught(IOError(errnoCode: code, reason: "injected receive failure"))
			var recovery = recoveries.makeAsyncIterator()
			#expect(await recovery.next() == .system(code))
			#expect(await clock.waitForSleepers(1))
			#expect(!first.isActive)
			await clock.advance(by: .milliseconds(100))
			var binding = binds.makeAsyncIterator()
			#expect(await binding.next() == Self.address)
			try await second.writeInbound(Self.datagram("inbound after"))
			var input = packets.makeAsyncIterator()
			#expect(await input.next() == ByteBuffer(string: "inbound after"))
			try await socket.send(Self.datagram("outbound after"))
			let after = try await second.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			#expect(after.data == ByteBuffer(string: "outbound after"))
		}
		#expect(!second.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("A send rejected with EMSGSIZE drops only that datagram; the same socket keeps running")
	func oversizedSend() async throws {
		let clock = PeerManualClock()
		let (channel, initial) = try await Self.socket()
		let (packets, received) = AsyncStream<ByteBuffer>.makeStream()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { _ throws(UDPRecoveryError) in
			Issue.record("An oversized send must not rebind")
			throw .closed
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do { try await socket.run { received.yield($0.data) } } catch UDPRecoveryError.cancelled {}
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			// How NIO reports a recoverable datagram write failure (PendingDatagramWritesManager).
			channel.pipeline.fireErrorCaught(IOError(errnoCode: EMSGSIZE, reason: "oversized datagram"))
			try await channel.writeInbound(Self.datagram("still reading"))
			var input = packets.makeAsyncIterator()
			#expect(await input.next() == ByteBuffer(string: "still reading"))
			try await socket.send(Self.datagram("still writing"))
			let after = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			#expect(after.data == ByteBuffer(string: "still writing"))
			#expect(channel.isActive)
			#expect(await clock.pendingSleepCount == 0)
		}
	}

	@Test("An error thrown by the receive handler stays terminal, even with an errno")
	func receiveHandlerErrorIsTerminal() async throws {
		let clock = PeerManualClock()
		let (channel, initial) = try await Self.socket()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { _ throws(UDPRecoveryError) in
			Issue.record("A handler failure must not bind again")
			throw .closed
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.system(EBADF)) {
					try await socket.run { _ throws(UDPRecoveryError) in throw .system(EBADF) }
				}
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await channel.writeInbound(Self.datagram("rejected"))
			try await group.waitForAll()
		}
		#expect(!channel.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Cancellation during recovery removes its sleeper and never binds")
	func cancelRecovery() async throws {
		let clock = PeerManualClock()
		let (channel, initial) = try await Self.socket()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { _ throws(UDPRecoveryError) in
			Issue.record("Cancelled recovery must not bind")
			throw .closed
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			channel.pipeline.fireErrorCaught(IOError(errnoCode: ENETUNREACH, reason: "route removed"))
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		#expect(!channel.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}
	@Test("Ordinary close stays terminal")
	func ordinaryClose() async throws {
		let (channel, initial) = try await Self.socket()
		let clock = PeerManualClock()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { _ throws(UDPRecoveryError) in
			Issue.record("Normal close must not rebind")
			throw .closed
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.closed) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await channel.close()
		}
		await #expect(throws: UDPRecoveryError.closed) { try await socket.send(Self.datagram("stopped")) }
		await #expect(throws: UDPRecoveryError.alreadyStarted) { try await socket.run { _ in } }
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Terminal closing write retains its errno", arguments: [EACCES, EBADF, EINVAL, EIO])
	func terminalWrite(_ code: Int32) async throws {
		let (channel, initial) = try await Self.socket()
		let clock = PeerManualClock()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.system(code)) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await channel.testingEventLoop.executeInContext {
				try channel.pipeline.syncOperations.addHandler(ClosingUDPWrite(code: code), position: .first)
			}
			try await socket.send(Self.datagram("fails"))
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	// NIO closes on a fatal datagram write error and fails every pending write
	// with that error. The observer watches only each flush's last write.
	@Test("A closing write anywhere in a flushed batch retains its errno", arguments: [0, 1, 2])
	func terminalBatchWrite(_ failing: Int) async throws {
		let (channel, initial) = try await Self.socket()
		let clock = PeerManualClock()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.system(EACCES)) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await channel.testingEventLoop.executeInContext {
				try channel.pipeline.syncOperations.addHandler(
					FlushingUDPWriteFailure(code: EACCES, failing: "packet \(failing)"),
					position: .first
				)
			}
			try await socket.send(contentsOf: (0..<3).map { Self.datagram("packet \($0)") })
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	// wireguard-go disables UDP GSO after the kernel rejects it. An ordinary
	// write with the same errno on the replacement remains terminal.
	@Test("A rejected segmentation write disables offload and rebinds once")
	func segmentationFallback() async throws {
		let policy = UDPSegmentationOffload(enabled: true)
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let clock = PeerManualClock()
		let (issues, report) = AsyncStream<UDPRecoveryError>.makeStream()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock, offload: policy) { _ in replacement }
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.system(EINVAL)) {
					try await socket.run(onRecovery: { report.yield($0) }) { _ in }
				}
			}
			for (channel, generation) in [(first, 0), (second, 1)] {
				// The replacement publishes its writer asynchronously after rebinding.
				while true {
					do throws(UDPRecoveryError) {
						try await socket.send(Self.datagram("ready \(generation)"))
						break
					} catch .unavailable {
						await Task.yield()
					}
				}
				_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
				try await channel.testingEventLoop.executeInContext {
					try channel.pipeline.syncOperations.addHandler(
						FlushingUDPWriteFailure(code: EINVAL, failing: "packet 0"),
						position: .first
					)
				}
				do {
					var firstPacket = Self.datagram("packet 0")
					if generation == 0 {
						firstPacket.metadata = .init(ecnState: .transportNotCapable, packetInfo: nil, segmentSize: 4)
					}
					try await socket.send(contentsOf: [firstPacket, Self.datagram("packet 1")])
				} catch {
					// The injected failure closes this generation; the run task reports it.
				}
				if generation == 0 {
					#expect(await clock.waitForSleepers(1))
					await clock.advance(by: .milliseconds(100))
				}
			}
		}
		report.finish()
		var reported: [UDPRecoveryError] = []
		for await issue in issues { reported.append(issue) }
		#expect(reported == [.segmentationRejected])
		#expect(!policy.enabled)
	}

	@Test(
		"Transient bind failures back off to five seconds; terminal bind errors stop",
		arguments: [EACCES, EADDRINUSE]
	)
	func bindBackoff(_ terminal: Int32) async throws {
		let (channel, initial) = try await Self.socket()
		let clock = PeerManualClock()
		let attempts = RecoveryBindAttempts(clock: clock, terminal: terminal)
		let (issues, report) = AsyncStream<UDPRecoveryError>.makeStream()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { address throws(UDPRecoveryError) in
			#expect(address == Self.address)
			return try await attempts.bind()
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.system(terminal)) {
					try await socket.run(onRecovery: { report.yield($0) }) { _ in }
				}
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			channel.pipeline.fireErrorCaught(IOError(errnoCode: ENETDOWN, reason: "link down"))
			for milliseconds in [100, 200, 400, 800, 1600, 3200, 5000, 5000] {
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .milliseconds(milliseconds))
			}
		}
		#expect(
			await attempts.times == [100, 300, 700, 1500, 3100, 6300, 11300, 16300].map { Duration.milliseconds($0) }
		)
		#expect(await clock.pendingSleepCount == 0)
		report.finish()
		var reported: [UDPRecoveryError] = []
		for await issue in issues { reported.append(issue) }
		#expect(
			reported
				== [ENETDOWN, EADDRNOTAVAIL, ENETDOWN, ENETUNREACH, EHOSTUNREACH, ETIMEDOUT, EADDRNOTAVAIL, ENETDOWN]
				.map { .system($0) }
		)
	}

	@Test("Cancellation during bind closes a late replacement and reports cleanup failure", arguments: [false, true])
	func cancelBind(failedClose: Bool) async throws {
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let clock = PeerManualClock()
		if failedClose {
			try await second.testingEventLoop.executeInContext {
				try second.pipeline.syncOperations.addHandler(FailingUDPClose(attempts: 1), position: .first)
			}
		}
		let expected: UDPRecoveryError = failedClose ? .cleanup(primary: .cancelled, failure: .system(EIO)) : .cancelled
		let (entered, enter) = AsyncStream<Void>.makeStream()
		let (waiting, wait) = AsyncStream<Void>.makeStream()
		defer {
			enter.finish()
			wait.finish()
		}
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { _ in
			enter.yield(())
			var iterator = waiting.makeAsyncIterator()
			_ = await iterator.next()
			return replacement
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: expected) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await first.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			first.pipeline.fireErrorCaught(IOError(errnoCode: ENETDOWN, reason: "link down"))
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .milliseconds(100))
			var iterator = entered.makeAsyncIterator()
			_ = await iterator.next()
			group.cancelAll()
		}
		#expect(!second.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(
		"A failed datagram on an active socket does not taint later ordinary closure",
		arguments: [EHOSTUNREACH, EMSGSIZE]
	)
	func nonclosingWrite(_ code: Int32) async throws {
		let (channel, initial) = try await Self.socket()
		let clock = PeerManualClock()
		let socket = RecoveringUDPSocket(socket: initial, clock: clock)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.closed) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await channel.testingEventLoop.executeInContext {
				try channel.pipeline.syncOperations.addHandler(DroppingUDPWrite(code: code), position: .first)
			}
			try await socket.send(Self.datagram("dropped"))
			try await socket.send(Self.datagram("survives"))
			let after = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			#expect(after.data == ByteBuffer(string: "survives"))
			#expect(channel.isActive)
			try await channel.close()
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Receiving resets retry delay and successive generations retain the binding")
	func repeatedRecovery() async throws {
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let (third, last) = try await Self.socket()
		let clock = PeerManualClock()
		let bindings = RecoverySocketSequence(sockets: [replacement, last])
		let (packets, received) = AsyncStream<Void>.makeStream()
		defer { received.finish() }
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { address throws(UDPRecoveryError) in
			#expect(address == Self.address)
			return try await bindings.next()
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in received.yield(()) } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await first.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			var iterator = packets.makeAsyncIterator()
			for (old, new) in [(first, second), (second, third)] {
				old.pipeline.fireErrorCaught(IOError(errnoCode: ENETDOWN, reason: "link down"))
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .milliseconds(100))
				try await new.writeInbound(Self.datagram("working"))
				_ = await iterator.next()
				#expect(!old.isActive)
			}
			group.cancelAll()
		}
		#expect(clock.now.offset == .milliseconds(200))
		#expect(!third.isActive)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Cancelling a sender awaiting startup does not prevent a later sender")
	func cancelStartupSend() async throws {
		let (channel, initial) = try await Self.socket()
		let socket = RecoveringUDPSocket(socket: initial, clock: PeerManualClock())
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.send(Self.datagram("cancelled")) }
			}
			group.cancelAll()
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in } }
			}
			try await socket.send(Self.datagram("ready"))
			let packet = try await channel.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			#expect(packet.data == ByteBuffer(string: "ready"))
			group.cancelAll()
		}
		#expect(!channel.isActive)
	}

	@Test("Scoped shutdown of queued writes does not hide a transient receive error")
	func receiveWithPendingWrite() async throws {
		let (first, initial) = try await Self.socket()
		let (second, replacement) = try await Self.socket()
		let clock = PeerManualClock()
		let (queued, signal) = AsyncStream<Void>.makeStream()
		let (packets, received) = AsyncStream<Void>.makeStream()
		defer {
			signal.finish()
			received.finish()
		}
		let socket = RecoveringUDPSocket(socket: initial, clock: clock) { _ in replacement }
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: UDPRecoveryError.cancelled) { try await socket.run { _ in received.yield(()) } }
			}
			try await socket.send(Self.datagram("ready"))
			_ = try await first.waitForOutboundWrite(as: UDPDriver.Datagram.self)
			try await first.testingEventLoop.executeInContext {
				try first.pipeline.syncOperations.addHandler(HoldingUDPWrite(queued: signal), position: .first)
			}
			try await socket.send(Self.datagram("queued"))
			var waiting = queued.makeAsyncIterator()
			_ = await waiting.next()
			first.pipeline.fireErrorCaught(IOError(errnoCode: ENETDOWN, reason: "read failure with queued write"))
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .milliseconds(100))
			try await second.writeInbound(Self.datagram("working"))
			var input = packets.makeAsyncIterator()
			_ = await input.next()
			group.cancelAll()
		}
		#expect(!second.isActive)
	}

	// U6: Go's DisableUDPGRO rebinds after control changes it; Swift sets the
	// option on the open socket and on each generation as it starts.
	@Test(
		"Control's receive-aggregation switch reaches the open socket",
		.enabled(if: System.supportsUDPReceiveOffload)
	)
	func receiveAggregationSwitch() async throws {
		let initial = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let channel = initial.channel
		let control = UDPOffloadControl()
		// Published before the first generation, as a first map can be.
		#expect(control.update(UDPOffloadSwitches(disablesReceiveAggregation: true)))
		#expect(try await channel.getOption(.datagramReceiveOffload) == true)
		let socket = RecoveringUDPSocket(socket: initial, clock: ContinuousClock(), control: control)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try? await socket.run { _ in } }
			// The generation applies the switch before its first send can proceed.
			try await socket.send(.init(remoteAddress: channel.localAddress!, data: ByteBuffer(string: "x")))
			#expect(try await channel.getOption(.datagramReceiveOffload) == false)
			#expect(control.update(UDPOffloadSwitches()))
			await socket.applyReceiveAggregation()
			#expect(try await channel.getOption(.datagramReceiveOffload) == true)
			// Unchanged receive switches report no change, even when others move.
			#expect(!control.update(UDPOffloadSwitches(disablesSegmentation: true, appendsSentinelTail: true)))
			#expect(control.switches == UDPOffloadSwitches(disablesSegmentation: true, appendsSentinelTail: true))
			group.cancelAll()
		}
	}
}

/// NIO's scoped close hides its first error; the explicit retry must report its
/// own error. The final attempt also releases the fixture's actual channel.
private final class FailingUDPClose: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	var attempts: Int

	init(attempts: Int = 2) {
		self.attempts = attempts
	}

	func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		attempts -= 1
		if attempts == 0 { context.close(mode: mode, promise: nil) }
		promise?.fail(IOError(errnoCode: EIO, reason: "reported close failure"))
	}
}

/// Models NIO's closing write failure: lifecycle becomes inactive, then pending
/// write promises receive the original errno before channel removal completes.
private final class ClosingUDPWrite: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	let code: Int32

	init(code: Int32) {
		self.code = code
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		context.close(promise: nil)
		promise?.fail(IOError(errnoCode: code, reason: "injected closing write failure"))
	}
}

/// Models NIO's flush: writes succeed in order until the failing datagram, which
/// fails with every later pending write before the channel closes.
private final class FlushingUDPWriteFailure: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	let code: Int32
	let failing: String
	private var pending: [(String, EventLoopPromise<Void>?)] = []

	init(
		code: Int32,
		failing: String
	) {
		self.code = code
		self.failing = failing
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		pending.append((String(buffer: unwrapOutboundIn(data).data), promise))
	}

	func flush(context: ChannelHandlerContext) {
		let writes = pending
		pending.removeAll()
		guard let index = writes.firstIndex(where: { $0.0 == failing }) else {
			for write in writes { write.1?.succeed() }
			return
		}
		for write in writes[..<index] { write.1?.succeed() }
		context.close(promise: nil)
		let error = IOError(errnoCode: code, reason: "injected closing write failure")
		for write in writes[index...] { write.1?.fail(error) }
	}
}

private actor RecoveryBindAttempts {
	let clock: PeerManualClock
	let terminal: Int32
	var times: [Duration] = []

	init(
		clock: PeerManualClock,
		terminal: Int32
	) {
		self.clock = clock
		self.terminal = terminal
	}

	func bind() throws(UDPRecoveryError) -> UDPDriver.Socket {
		times.append(clock.now.offset)
		let transient = [EADDRNOTAVAIL, ENETDOWN, ENETUNREACH, EHOSTUNREACH, ETIMEDOUT, EADDRNOTAVAIL, ENETDOWN]
		throw .system(times.count == 8 ? terminal : transient[times.count - 1])
	}
}

private final class DroppingUDPWrite: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	let code: Int32
	var dropped = false

	init(code: Int32) {
		self.code = code
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		if !dropped {
			dropped = true
			promise?.fail(IOError(errnoCode: code, reason: "per-datagram error"))
		} else {
			context.write(data, promise: promise)
		}
	}
}

private actor RecoverySocketSequence {
	var sockets: [UDPDriver.Socket]

	init(sockets: [UDPDriver.Socket]) {
		self.sockets = sockets
	}

	func next() throws(UDPRecoveryError) -> UDPDriver.Socket {
		guard !sockets.isEmpty else { throw .closed }
		return sockets.removeFirst()
	}
}

private final class HoldingUDPWrite: ChannelOutboundHandler {
	typealias OutboundIn = UDPDriver.Datagram
	let queued: AsyncStream<Void>.Continuation
	var pending: EventLoopPromise<Void>?

	init(queued: AsyncStream<Void>.Continuation) {
		self.queued = queued
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		precondition(pending == nil)
		pending = promise
		queued.yield(())
	}

	func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		context.close(mode: mode, promise: promise)
		pending?.fail(ChannelError.ioOnClosedChannel)
		pending = nil
	}
}
