// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Compatibility
package import Tunnel

/// A raw-IP userspace interface driven within its caller's task tree. Ingress
/// beyond `inputPacketLimit` is dropped and counted without suspending; the
/// runner waits while `outputPacketHighWater` packets await `receive()` (N10).
/// Control commands use suspension at the configured capacity. Output is
/// drained before receive reports EOF.
package actor UserspaceStack: NetStack {
	package typealias Failure = NetstackError
	var interface: StackInterface
	private var input = UniqueArray<Packet>()
	private let output: PacketPipeQueue
	private var commands: [AddressCommand] = []
	private var commandWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var nextID: UInt64 = 0
	var started = false
	private var closed = false
	var isClosed: Bool { closed }
	var wake: AsyncStream<Void>.Continuation?
	private var socketWaiters = SocketWaiters()
	var socketsNeedPoll = false
	/// Ingress packets dropped at `inputPacketLimit` (N10), like Go's
	/// `queueFullDropped`.
	package private(set) var droppedIngressPackets: UInt64 = 0

	package init(configuration: NetstackConfiguration = .init()) {
		precondition(configuration.commandCapacity == nil || configuration.commandCapacity! >= 0)
		precondition(configuration.inputPacketLimit.map { $0 > 0 } ?? true)
		interface = StackInterface(configuration: configuration)
		output = PacketPipeQueue(capacity: nil, highWater: configuration.outputPacketHighWater)
	}

	package func send(_ packets: consuming UniqueArray<Packet>) throws(NetstackError) {
		if packets.isEmpty { return }
		guard !Task.isCancelled else { throw .cancelled }
		guard !closed else { throw .closed }
		var packets = consume packets
		// N10: drop-tail at the ingress limit, as Go's link queues do. Never
		// suspend: the forwarding loop delivers loopback packets here while the
		// runner may be waiting for that loop to drain its output.
		if let limit = interface.configuration.inputPacketLimit {
			let excess = input.count + packets.count - limit
			if excess > 0 {
				let dropped = min(excess, packets.count)
				packets.removeLast(dropped)
				droppedIngressPackets &+= UInt64(dropped)
				if packets.isEmpty { return }
			}
		}
		if input.isEmpty {
			// Reuse the owned batch storage: it cut 3.9% of allocated bytes on ingress.
			input = consume packets
		} else {
			packets.edit { input.append(moving: &$0) }
		}
		wake?.yield()
	}

	package func receive() async throws(NetstackError) -> UniqueArray<Packet>? {
		try await output.receive()
	}

	/// Socket operations run directly on this actor. Buffer exhaustion suspends
	/// the caller; it does not block the runner or introduce a second command bus.
	/// The body borrows the unique socket, so it cannot return its owner.
	package func withUDPSocket<R: Sendable>(
		at endpoint: UDPEndpoint,
		body: @Sendable (borrowing UDPSocket) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await waitForRunner()
		let handle = try interface.bindUDP(endpoint)
		defer {
			do {
				try interface.closeUDP(handle)
			} catch {
				// closeUDP only fails for an invalid handle. Global stack shutdown
				// may already have closed this scope's uniquely owned socket.
			}
			signalSocketChange()
		}
		let socket = UDPSocket(stack: self, handle: handle, local: endpoint)
		return try await body(socket)
	}

	func sendUDP(
		_ handle: UDPSocketHandle,
		payload: consuming Packet,
		to remote: UDPEndpoint
	) async throws(NetstackError) {
		while true {
			try checkSocketOperation()
			if try interface.sendUDP(handle, to: remote, payload: payload.bytes) {
				socketsNeedPoll = true
				wake?.yield()
				return
			}
			await waitForSocketChange()
		}
	}

	func receiveUDP(
		_ handle: UDPSocketHandle,
		maximumLength: Int?
	) async throws(NetstackError) -> UDPDatagram<Packet> {
		try await readUDP(handle, maximumLength: maximumLength, as: Packet.self)
	}

	func receiveUDPBytes(
		_ handle: UDPSocketHandle,
		maximumLength: Int?
	) async throws(NetstackError) -> UDPDatagram<[UInt8]> {
		try await readUDP(handle, maximumLength: maximumLength, as: [UInt8].self)
	}

	private func readUDP<Buffer: SocketReceiveBuffer & ~Copyable>(
		_ handle: UDPSocketHandle,
		maximumLength: Int?,
		as bufferType: Buffer.Type
	) async throws(NetstackError) -> UDPDatagram<Buffer> {
		while true {
			try checkSocketOperation()
			if let datagram = try interface.readUDP(handle, maximumLength: maximumLength, as: bufferType) {
				return datagram
			}
			// Only this socket's datagram, closure or shutdown resumes it: waking
			// every receiver on every stack event made 64 idle sockets slow one
			// socket's delivery 28-fold (`sync.udpWaiters64x256`).
			await waitForSocketChange(.udpReceive(handle))
		}
	}

	func checkSocketOperation() throws(NetstackError) {
		guard !Task.isCancelled else { throw .cancelled }
		try checkOpen()
	}

	func checkOpen() throws(NetstackError) {
		guard !closed else { throw .closed }
	}

	func waitForSocketChange(_ condition: SocketWaitCondition = .changed) async {
		let id = nextID
		nextID += 1
		let (stream, continuation) = AsyncStream<Void>.makeStream()
		socketWaiters.append(id: id, condition: condition, continuation: continuation)
		defer { socketWaiters.remove(id: id) }
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}

	func signalSocketChange() {
		socketWaiters.signal(
			sockets: interface.tcpSockets,
			listeners: interface.tcpListeners,
			udpSockets: interface.udpSockets,
			closed: closed
		)
	}

	/// Replaces the interface addresses; the stack then has no Tailscale
	/// Service addresses.
	package func setAddresses(_ addresses: [IPAddress]) async throws(NetstackError) {
		try await setAddresses(addresses, services: [:])
	}

	/// Replaces the interface addresses and the Tailscale Service addresses,
	/// each with its Service's name (see ``TCPCatchAllScope/service(_:port:)``).
	package func setAddresses(
		_ addresses: [IPAddress],
		services: [IPAddress: String]
	) async throws(NetstackError) {
		while !canSubmitCommand {
			guard !Task.isCancelled else { throw .cancelled }
			guard !closed else { throw .closed }
			let id = nextID
			nextID += 1
			let (stream, signal) = AsyncStream<Void>.makeStream()
			commandWaiters[id] = signal
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			commandWaiters.removeValue(forKey: id)
		}
		guard !Task.isCancelled else { throw .cancelled }
		guard !closed else { throw .closed }
		let (response, completion) = AsyncStream<NetstackError?>.makeStream(
			bufferingPolicy: .bufferingNewest(1)
		)
		commands.append(AddressCommand(addresses: addresses, services: services, completion: completion))
		wake?.yield()
		var iterator = response.makeAsyncIterator()
		let result = await iterator.next()
		guard !Task.isCancelled else { throw .cancelled }
		guard let result else { throw .closed }
		if let result { throw result }
	}

	@specialized(where C == ContinuousClock)
	package func run<C: Clock<Duration>>(clock: C) async throws(NetstackError) {
		guard !started else { throw .alreadyStarted }
		guard !closed else { throw .closed }
		started = true
		signalSocketChange()
		let failure: NetstackError
		do {
			try await runLoop(clock: clock)
			failure = .closed
		} catch {
			failure = error
		}
		await close()
		throw failure
	}

	package func close() async {
		closed = true
		wake?.yield()
		for command in commands {
			command.completion.yield(.closed)
			command.completion.finish()
		}
		commands.removeAll()
		for waiter in commandWaiters.values { waiter.finish() }
		commandWaiters.removeAll()
		input = UniqueArray()
		// Mutate inside StackInterface; see resetCongestion(toward:) for the Swift 6.4.1 defect.
		interface.closeAllUDP()
		interface.tcpSockets = UniqueArray()
		interface.releasedTCPCount = 0
		interface.tcpListeners.removeAll()
		interface.tcpCatchAllCount = 0
		signalSocketChange()
		await output.close()
	}

	var interfaceAddresses: [IPAddress] { interface.addresses }
	var fragmentReassemblyActive: Bool { interface.reassembly.activeCount > 0 }
	var fragmentReassemblyCount: Int { interface.reassembly.activeCount }
	var socketWaiterCount: Int { socketWaiters.count }
	func waitForOutputBackpressure() async { await output.waitForBackpressure() }
	var openUDPSocketCount: Int {
		var count = 0
		for index in 0..<interface.udpSockets.count where !interface.udpSockets[index].closed {
			count += 1
		}
		return count
	}

	private var canSubmitCommand: Bool {
		guard let capacity = interface.configuration.commandCapacity else { return true }
		if capacity == 0 { return wake != nil && commands.isEmpty }
		return commands.count < capacity
	}

	@specialized(where C == ContinuousClock)
	private func runLoop<C: Clock<Duration>>(clock: C) async throws(NetstackError) {
		// One wake stream serves every idle wait. Creating a stream and a waiter
		// task per wait dominated idle-to-busy transitions, as in PeerRuntime's
		// timer. Producers yield only while
		// `wake` is set, so at most one signal is buffered.
		let (wakes, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		defer { signal.finish() }
		do {
			// Timer children live for the whole loop and are cancelled with it.
			try await withThrowingDiscardingTaskGroup { timers in
				// An explicit close returns normally; the group would otherwise
				// wait for a pending timer's deadline.
				defer { timers.cancelAll() }
				try await runLoop(clock: clock, wakes: wakes, signal: signal, timers: &timers)
			}
		} catch let error as NetstackError {
			throw error
		} catch {
			throw .clockFailure
		}
	}

	@specialized(where C == ContinuousClock)
	private func runLoop<C: Clock<Duration>>(
		clock: C,
		wakes: AsyncStream<Void>,
		signal: AsyncStream<Void>.Continuation,
		timers: inout ThrowingDiscardingTaskGroup<any Error>
	) async throws(NetstackError) {
		let epoch = clock.now
		var wakeIterator = wakes.makeAsyncIterator()
		// The deadline of the newest pending timer child. A busy transfer moves
		// the retransmission deadline later on every ACK. Creating, cancelling and
		// joining a child task and clock sleep for every idle wait made direct
		// public sends use 22% more CPU for 7% less throughput
		// A later deadline instead reuses the pending
		// timer: its early wake re-arms then. An earlier deadline adds a new child;
		// the superseded one wakes spuriously, which is harmless because every
		// wake re-evaluates all deadlines.
		var armed: C.Instant?
		while !closed {
			guard !Task.isCancelled else { throw .cancelled }
			processCommands()
			let now = epoch.duration(to: clock.now)
			interface.expireFragments(at: now)
			var pending = exchange(&input, with: UniqueArray())
			var replies = UniqueArray<Packet>()
			for index in 0..<pending.count {
				var produced = interface.process(Packet.take(from: &pending[index]), now: now)
				if replies.isEmpty {
					replies = consume produced
				} else {
					produced.edit { replies.append(moving: &$0) }
				}
				// Amortize actor handoffs over packets already available. Flush the
				// final partial batch immediately; there is no batching delay/timer.
				if index % 64 == 63 || index == pending.count - 1 {
					signalSocketChange()
					if !replies.isEmpty {
						try await output.send(exchange(&replies, with: UniqueArray()))
					}
					// Retain the existing bounded fairness/cancellation yield.
					if index % 64 == 63 { await Task.yield() }
				}
				guard !Task.isCancelled else { throw .cancelled }
				if closed { return }
			}
			if socketsNeedPoll {
				socketsNeedPoll = false
				let packets = interface.pollUDP()
				signalSocketChange()
				if !packets.isEmpty { try await output.send(packets) }
			}
			let tcpPackets = interface.pollTCP(now: now)
			// Address removal and TIME_WAIT expiry can change state without emitting
			// a packet. Wake socket callers after those transitions too.
			if interface.tcpPollChanged || !tcpPackets.isEmpty { signalSocketChange() }
			if !tcpPackets.isEmpty { try await output.send(tcpPackets) }
			if !input.isEmpty || !commands.isEmpty || socketsNeedPoll { continue }
			wake = signal
			for waiter in commandWaiters.values { waiter.finish() }
			var next = StackInterface.nextTCPDeadline(in: interface.tcpSockets)
			// Read through stored properties: Swift 6.4.1 copies the whole
			// StackInterface for several calls on `interface` in this loop.
			if interface.reassembly.activeCount > 0, let expiry = interface.reassembly.nextExpiry {
				// The reference's microsecond timestamps expire strictly after the deadline.
				let fragment = expiry + .microseconds(1)
				next = next.map { min($0, fragment) } ?? fragment
			}
			if let deadline = next.map({ epoch.advanced(by: $0) }) {
				if let current = armed, current <= deadline, clock.now < current {
					// The pending timer wakes no later than this deadline.
				} else {
					armed = deadline
					timers.addTask {
						do {
							try await clock.sleep(until: deadline, tolerance: .zero)
						} catch is CancellationError {
							return
						} catch {
							// Wake the loop so it observes the group failure.
							signal.yield()
							throw NetstackError.clockFailure
						}
						signal.yield()
					}
				}
			}
			_ = await wakeIterator.next(isolation: #isolation)
			wake = nil
			if let stop = Self.stopAfterWake(
				groupCancelled: { timers.isCancelled },
				taskCancelled: { Task.isCancelled }
			) {
				throw stop
			}
		}
	}

	/// Classifies a stop observed after a wake.
	///
	/// Task cancellation sets the task's flag before it cancels the timer group, so
	/// the group is read first: a cancelled group with an uncancelled task means a
	/// timer child's clock failed. Reading the task first could miss a cancellation
	/// that lands between the reads and then report it as a clock failure.
	static func stopAfterWake(
		groupCancelled: () -> Bool,
		taskCancelled: () -> Bool
	) -> NetstackError? {
		let failed = groupCancelled()
		if taskCancelled() { return .cancelled }
		return failed ? .clockFailure : nil
	}

	private func processCommands() {
		let pending = exchange(&commands, with: [])
		for command in pending {
			do {
				try interface.setAddresses(command.addresses)
				interface.setServiceAddresses(command.services)
				command.completion.yield(nil)
			} catch {
				command.completion.yield(error)
			}
			command.completion.finish()
		}
		for waiter in commandWaiters.values { waiter.finish() }
	}
}

private struct AddressCommand {
	let addresses: [IPAddress]
	let services: [IPAddress: String]
	let completion: AsyncStream<NetstackError?>.Continuation
}
