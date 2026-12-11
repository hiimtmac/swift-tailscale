// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore
import NIOPosix
import Synchronization

/// A single structured runner owns successive sockets. Protocol state and the
/// outbound producer outlive each socket; datagrams during recovery are dropped.
package actor RecoveringUDPSocket<C: Clock<Duration>> {
	package typealias Bind = @Sendable (SocketAddress) async throws(UDPRecoveryError) -> UDPDriver.Socket
	private let clock: C
	private let bind: Bind
	private let offload: UDPSegmentationOffload
	/// The node's control switches (U6); nil keeps every offload the kernel allows.
	private let control: UDPOffloadControl?
	/// The open generation's channel, for applying a changed switch in place.
	// swiftformat:disable:next redundantParens -- `any Channel?` is not an optional existential.
	private var channel: (any Channel)?
	private var initial: UDPDriver.Socket?
	private var writer: NIOAsyncChannelOutboundWriter<UDPDriver.Datagram>?
	private var failure: UDPWriteFailure?
	private var finished = false
	private var ready: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var nextWaiter: UInt64 = 0
	private var delay: Duration = .milliseconds(100)
	/// Set when the current generation's inbound stream failed, as opposed to
	/// the `receive` closure throwing (U5).
	private var receiveFailed = false

	package init(
		socket: UDPDriver.Socket,
		clock: C,
		offload: UDPSegmentationOffload = .shared,
		control: UDPOffloadControl? = nil,
		bind: Bind? = nil
	) {
		self.initial = socket
		self.clock = clock
		self.bind = bind ?? Self.bind(control: control)
		self.offload = offload
		self.control = control
	}

	/// Binds a replacement socket, reading control's receive switch at bind time.
	private static func bind(control: UDPOffloadControl?) -> Bind {
		{ address throws(UDPRecoveryError) in
			let aggregation = !(control?.switches.disablesReceiveAggregation ?? false)
			do {
				return try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
					.channelOption(
						ChannelOptions.recvAllocator,
						value: FixedSizeRecvByteBufferAllocator(capacity: 65535)
					)
					// Larger read cycles form larger receive batches; see DatagramReadBatcher.
					.channelOption(ChannelOptions.maxMessagesPerRead, value: UDPDriver.readsPerCycle)
					.bind(to: address) { channel in
						channel.eventLoop.makeCompletedFuture {
							try UDPDriver.wrap(channel, receiveAggregation: aggregation)
						}
					}
			} catch {
				throw UDPRecoveryError(error)
			}
		}
	}

	/// Applies control's receive-aggregation switch to the open socket (U6).
	/// Go rebinds because its socket fixes GRO at creation; Linux accepts the
	/// option on an open socket, so the port and its discovered endpoints stay.
	package func applyReceiveAggregation() async {
		guard let channel, let control else { return }
		let enabled = !control.switches.disablesReceiveAggregation
		// Best effort, as at bind: without the option every datagram is read individually.
		try? await channel.eventLoop.submit {
			UDPDriver.requestReceiveOffload(channel, enabled: enabled)
		}.get()
	}

	package func send(_ datagram: UDPDriver.Datagram) async throws(UDPRecoveryError) {
		let (writer, failure) = try await readyWriter()
		do {
			try await writer.write(datagram)
		} catch {
			throw Self.sendError(error, failure: failure)
		}
	}

	/// Publishes one ordered batch to NIO while retaining the current socket generation.
	package func send(contentsOf datagrams: [UDPDriver.Datagram]) async throws(UDPRecoveryError) {
		guard !datagrams.isEmpty else { return }
		let (writer, failure) = try await readyWriter()
		do {
			try await writer.write(contentsOf: datagrams)
		} catch {
			throw Self.sendError(error, failure: failure)
		}
	}

	/// Classifies a failed write, preferring the failure the socket recorded.
	private static func sendError(
		_ error: any Error,
		failure: UDPWriteFailure
	) -> UDPRecoveryError {
		if Task.isCancelled { return .cancelled }
		let reason = failure.error.withLock { $0 } ?? UDPRecoveryError(error)
		// The owner decides whether EOF is terminal. A sender can observe
		// closure before the read task has classified a receive failure.
		return reason == .closed ? .unavailable : reason
	}

	private func readyWriter() async throws(UDPRecoveryError) -> (
		NIOAsyncChannelOutboundWriter<UDPDriver.Datagram>, UDPWriteFailure
	) {
		// Wait only for initial publication. Each waiter has its own cancellation
		// stream, so cancelling one sender cannot wake or cancel another sender.
		if failure == nil, !finished {
			let id = nextWaiter
			nextWaiter += 1
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			ready[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			ready.removeValue(forKey: id)
		}
		guard !Task.isCancelled else { throw .cancelled }
		guard !finished else { throw .closed }
		guard let writer, let failure else { throw .unavailable }
		return (writer, failure)
	}

	/// Delivers datagrams one at a time; see `runBatches(onRecovery:receive:)`.
	package func run(
		onRecovery: @Sendable (UDPRecoveryError) async -> Void = { _ in },
		receive: @Sendable @escaping (UDPDriver.Datagram) async throws(UDPRecoveryError) -> Void
	) async throws(UDPRecoveryError) {
		try await runBatches(onRecovery: onRecovery) { batch throws(UDPRecoveryError) in
			for datagram in batch { try await receive(datagram) }
		}
	}

	/// Delivers each socket read cycle as one ordered batch.
	package func runBatches(
		onRecovery: @Sendable (UDPRecoveryError) async -> Void = { _ in },
		receive: @Sendable @escaping ([UDPDriver.Datagram]) async throws(UDPRecoveryError) -> Void
	) async throws(UDPRecoveryError) {
		guard var socket = initial else { throw .alreadyStarted }
		initial = nil
		defer {
			writer = nil
			channel = nil
			finished = true
			wakeSenders()
		}
		guard let address = socket.channel.localAddress else {
			try await close(socket, after: .closed)
			throw .closed
		}
		while true {
			let observed = UDPWriteFailure()
			var outcome = UDPRecoveryError.closed
			receiveFailed = false
			do {
				let channel = socket.channel
				self.channel = channel
				let offload = self.offload
				// The first socket was bound before control's first map; a switch
				// published since then applies here (U6).
				let disablesAggregation = control?.switches.disablesReceiveAggregation ?? false
				try await channel.eventLoop.submit {
					if disablesAggregation { UDPDriver.requestReceiveOffload(channel, enabled: false) }
					try channel.pipeline.syncOperations.addHandler(
						UDPWriteFailureObserver(failure: observed, offload: offload),
						position: .first
					)
				}.get()
				try await socket.executeThenClose { input, output in
					try await self.read(input: input, output: output, observed: observed, receive: receive)
				}
			} catch {
				outcome = UDPRecoveryError(error)
				try await close(socket, after: outcome)
			}
			writer = nil
			channel = nil
			if Task.isCancelled { throw .cancelled }
			if outcome == .closed, let closingWrite = observed.error.withLock({ $0 }) { outcome = closingWrite }
			guard outcome.rebinds || (receiveFailed && outcome.rebindsAfterReceiveFailure) else { throw outcome }
			await onRecovery(outcome)
			// executeThenClose has joined the old socket before any bind. Keep the
			// actual local address (including IPv6 scope) and its allocated port.
			while true {
				do {
					try await clock.sleep(for: delay)
				} catch {
					throw Task.isCancelled ? .cancelled : UDPRecoveryError(error)
				}
				delay = min(delay * 2, .seconds(5))
				guard !Task.isCancelled else { throw .cancelled }
				do {
					socket = try await bind(address)
				} catch {
					if Task.isCancelled { throw .cancelled }
					guard error.canRetryBind else { throw error }
					await onRecovery(error)
					continue
				}
				if Task.isCancelled {
					try await close(socket, after: .cancelled)
					throw .cancelled
				}
				break
			}
		}
	}

	private func close(
		_ socket: UDPDriver.Socket,
		after primary: UDPRecoveryError
	) async throws(UDPRecoveryError) {
		do {
			try await socket.channel.close()
		} catch ChannelError.alreadyClosed {
			// executeThenClose normally releases the channel before this retry.
		} catch {
			// A failed close must not disappear or authorize rebinding a socket
			// whose release could not be confirmed. Retain the initiating error.
			throw .cleanup(primary: primary, failure: UDPRecoveryError(error))
		}
	}

	private func wakeSenders() {
		for continuation in ready.values { continuation.finish() }
		ready.removeAll(keepingCapacity: true)
	}

	private func read(
		input: NIOAsyncChannelInboundStream<[UDPDriver.Datagram]>,
		output: NIOAsyncChannelOutboundWriter<UDPDriver.Datagram>,
		observed: UDPWriteFailure,
		receive: @Sendable ([UDPDriver.Datagram]) async throws(UDPRecoveryError) -> Void
	) async throws(UDPRecoveryError) {
		writer = output
		failure = observed
		wakeSenders()
		var batches = input.makeAsyncIterator()
		while true {
			let batch: [UDPDriver.Datagram]
			do {
				guard let next = try await batches.next() else { return }
				batch = next
			} catch {
				receiveFailed = true
				throw Self.retain(UDPRecoveryError(error), in: observed)
			}
			// Receiving proves a working generation; enqueuing an async write
			// alone does not. Repeated failures without traffic stay rate-limited.
			delay = .milliseconds(100)
			do {
				try await receive(batch)
			} catch {
				throw Self.retain(error, in: observed)
			}
		}
	}

	/// Preserves a read or application error before scoped shutdown fails any
	/// outstanding writes with a generic closed-channel error.
	private static func retain(_ reason: UDPRecoveryError, in observed: UDPWriteFailure) -> UDPRecoveryError {
		observed.error.withLock { $0 = reason }
		return reason
	}
}
