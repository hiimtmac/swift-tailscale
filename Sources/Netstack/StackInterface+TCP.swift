// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Packet dispatch follows smoltcp 0.14.0.
package import BART
package import Compatibility
package import Tunnel

extension StackInterface {
	/// Match the operation's existing progress/error ordering. Registration and
	/// this check both run on UserspaceStack, so no readiness event can be lost
	/// between inspecting the socket and suspending its caller.
	func socketWaitIsReady(_ condition: SocketWaitCondition) -> Bool {
		Self.socketWaitIsReady(condition, sockets: tcpSockets, listeners: tcpListeners, udpSockets: udpSockets)
	}

	/// Takes only the socket tables: passing the whole interface to a
	/// non-inlined call copies it (about 580 bytes) on every runner pass.
	static func socketWaitIsReady(
		_ condition: SocketWaitCondition,
		sockets: borrowing UniqueArray<TCPSocketSlot>,
		listeners: [TCPListenerState],
		udpSockets: borrowing UniqueArray<UDPSocketState>
	) -> Bool {
		switch condition {
		case .changed: return true
		case .udpReceive(let handle):
			guard handle.index >= 0, handle.index < udpSockets.count, !udpSockets[handle.index].closed,
				udpSockets[handle.index].generation == handle.generation
			else { return true }
			return udpSockets[handle.index].received.hasDatagram
		case .accept(let handle):
			guard isValidListener(handle, in: listeners) else { return true }
			return listeners[handle.index].pending.contains {
				sockets[$0.index].current.state != .synReceived
			}
		case .connect(let handle):
			guard isValidTCP(handle, in: sockets) else { return true }
			return !sockets[handle.index].current.state.sendsSYN
		case .send(let handle):
			guard isValidTCP(handle, in: sockets) else { return true }
			return !sockets[handle.index].current.state.maySend
				|| sockets[handle.index].current.transmitted.available > 0
		case .sendDrained(let handle):
			guard isValidTCP(handle, in: sockets) else { return true }
			return sockets[handle.index].current.acknowledgedLocalFIN
				|| sockets[handle.index].current.state == .closed
		case .receive(let handle, let maximumLength):
			guard isValidTCP(handle, in: sockets) else { return true }
			if sockets[handle.index].current.received.buffer.count > 0 {
				return maximumLength != 0
			}
			return sockets[handle.index].current.receivedFIN
				|| !sockets[handle.index].current.state.mayReceive
		case .receiveClosed(let handle):
			guard isValidTCP(handle, in: sockets) else { return true }
			return sockets[handle.index].current.receivedFIN
				|| !sockets[handle.index].current.state.mayReceive
		}
	}

	/// A dynamic port (49152...65535) that no live TCP socket or listener uses on
	/// `address`. Random choice keeps ports unpredictable, as in Rust; checking use
	/// prevents two connections sharing one 4-tuple, which left one never completing.
	package func ephemeralTCPPort(on address: IPAddress) throws(NetstackError) -> UInt16 {
		var used = Set<UInt16>()
		for index in 0..<tcpSockets.count {
			let local = tcpSockets[index].current.local
			let idle =
				tcpSockets[index].released && tcpSockets[index].current.state == .closed
				&& tcpSockets[index].current.remote == nil
			if !idle, local.address == address { used.insert(local.port) }
		}
		// A closed listener's slot waits for reuse; its port is free.
		for listener in tcpListeners where !listener.closed && listener.local.address == address {
			used.insert(listener.local.port)
		}
		for _ in 0..<16 {
			let port = UInt16.random(in: 49152...UInt16.max)
			if !used.contains(port) { return port }
		}
		guard let port = (49152...UInt16.max).first(where: { !used.contains($0) }) else { throw .unaddressable }
		return port
	}

	/// Resets congestion and RTT state for connections to `addresses`; with
	/// `flightLost`, data in flight is resent at the next poll (N13).
	mutating func resetCongestion(toward addresses: [IPAddress], flightLost: Bool = false) {
		guard !addresses.isEmpty else { return }
		for index in 0..<tcpSockets.count {
			guard let remote = tcpSockets[index].current.remote, addresses.contains(remote.address) else { continue }
			tcpSockets[index].connection.resetPathState(flightLost: flightLost)
		}
	}

	/// Records whether the peers at `addresses` are on a direct path and resizes
	/// the receive windows offered to their existing connections.
	mutating func setDirectPath(
		_ direct: Bool,
		toward addresses: [IPAddress]
	) {
		guard configuration.tcpDirectReceiveBufferLimit != nil, !addresses.isEmpty else { return }
		if direct {
			directAddresses.formUnion(addresses)
		} else {
			directAddresses.subtract(addresses)
		}
		let limit = direct ? Int.max : configuration.tcpBufferSize
		for index in 0..<tcpSockets.count {
			guard let remote = tcpSockets[index].current.remote, addresses.contains(remote.address) else { continue }
			tcpSockets[index].connection.receiveWindowLimit = limit
		}
	}

	/// The receive window limit for a new connection toward `address`. Without a
	/// direct-path limit the ring is fixed and its free space is advertised.
	private func receiveWindowLimit(toward address: IPAddress) -> Int {
		guard configuration.tcpDirectReceiveBufferLimit != nil, !directAddresses.contains(address) else {
			return .max
		}
		return configuration.tcpBufferSize
	}

	package mutating func connectTCP(
		from local: TCPEndpoint,
		to remote: TCPEndpoint
	) throws(NetstackError) -> TCPHandle {
		guard local.address.isIPv4 == remote.address.isIPv4 else { throw .wrongIPVersion }
		guard local.port != 0, remote.port != 0,
			!local.address.stackUnspecified, !remote.address.stackUnspecified
		else { throw .unaddressable }
		var connection = makeTCPConnection(local: local, listening: false)
		connection.receiveWindowLimit = receiveWindowLimit(toward: remote.address)
		// A new socket may now be the lowest-slot match for this 4-tuple.
		tcpFlowHints.removeValue(forKey: TCPFlowKey(local: local, remote: remote))
		connection.connect(to: remote, sequence: initialTCPSequence(local: local, remote: remote))
		// Establishment restores the data budget (N14).
		connection.retransmissionRetries = configuration.tcpConnectRetries
		return insertTCP(consume connection)
	}

	package mutating func listenTCP(at local: TCPEndpoint) throws(NetstackError) -> TCPHandle {
		guard local.port != 0 else { throw .unaddressable }
		let current = insertTCP(makeTCPConnection(local: local, listening: true))
		let generation = nextTCPGeneration
		nextTCPGeneration += 1
		let listener = TCPListenerState(local: local, generation: generation, current: current)
		for index in tcpListeners.indices where tcpListeners[index].closed {
			tcpListeners[index] = listener
			return TCPHandle(index: index, generation: generation)
		}
		tcpListeners.append(listener)
		return TCPHandle(index: tcpListeners.count - 1, generation: generation)
	}

	/// A listener for SYNs that no listener or connection owns, within `scope`.
	/// Its placeholder socket binds port 0, which no segment carries, so the
	/// listener loops skip it as they skip an idle listener.
	package mutating func listenTCPCatchAll(_ scope: TCPCatchAllScope) throws(NetstackError) -> TCPHandle {
		let placeholder: TCPEndpoint
		switch scope {
		case .forwarded:
			guard configuration.forwarding else { throw .unaddressable }
			placeholder = TCPEndpoint(address: .v6(.init(repeating: 0)), port: 0)
		case .unlistened(let address):
			placeholder = TCPEndpoint(address: address, port: 0)
		case .service:
			placeholder = TCPEndpoint(address: .v6(.init(repeating: 0)), port: 0)
		}
		let current = insertTCP(makeTCPConnection(local: placeholder, listening: true))
		let generation = nextTCPGeneration
		nextTCPGeneration += 1
		var listener = TCPListenerState(local: placeholder, generation: generation, current: current)
		listener.catchAll = scope
		tcpCatchAllCount += 1
		for index in tcpListeners.indices where tcpListeners[index].closed {
			tcpListeners[index] = listener
			return TCPHandle(index: index, generation: generation)
		}
		tcpListeners.append(listener)
		return TCPHandle(index: tcpListeners.count - 1, generation: generation)
	}

	/// The open catch-all listener whose scope covers `destination`.
	private func catchAllListener(for destination: TCPEndpoint) -> Int? {
		for index in tcpListeners.indices where !tcpListeners[index].closed {
			switch tcpListeners[index].catchAll {
			case .forwarded?
			where !addresses.contains(destination.address) && serviceAddresses[destination.address] == nil:
				return index
			case .unlistened(let address)? where address == destination.address: return index
			case .service(let name, let port)?
			where port == destination.port && serviceAddresses[destination.address] == name:
				return index
			default: continue
			}
		}
		return nil
	}

	/// The open Service listener covering `destination`.
	private func serviceListener(for destination: TCPEndpoint) -> Int? {
		guard let name = serviceAddresses[destination.address] else { return nil }
		return tcpListeners.indices.first { index in
			!tcpListeners[index].closed && tcpListeners[index].catchAll == .service(name, port: destination.port)
		}
	}

	/// Opens a passive connection bound to the SYN's destination, as a listener
	/// at that endpoint would, and queues it for the catch-all's accept. A full
	/// backlog refuses with a reset, as an ordinary listener does.
	private mutating func acceptCatchAll(
		_ segment: TCPSegment,
		payload bytes: Span<UInt8>,
		into listener: Int,
		output: inout UniqueArray<Packet>
	) {
		guard tcpListeners[listener].pending.count < configuration.tcpListenBacklog ?? .max else {
			appendTCPPacket(segment.resetReply(payloadLength: bytes.count), to: &output)
			return
		}
		let handle = insertTCP(makeTCPConnection(local: segment.destination, listening: true))
		if tcpListeners[listener].catchAll == .forwarded { tcpSockets[handle.index].forwarded = true }
		tcpFlowHints.removeValue(forKey: TCPFlowKey(local: segment.destination, remote: segment.source))
		tcpSockets[handle.index].connection.receiveWindowLimit = receiveWindowLimit(toward: segment.source.address)
		if let reply = tcpSockets[handle.index].connection.process(
			segment,
			payload: bytes,
			now: tcpNow,
			initialSequence: initialTCPSequence(local: segment.destination, remote: segment.source)
		) {
			appendTCPPacket(reply, to: &output)
		}
		tcpListeners[listener].pending.append(handle)
	}

	package mutating func acceptTCP(_ listener: TCPHandle) throws(NetstackError) -> TCPHandle? {
		try validateListener(listener)
		var pending: [TCPHandle] = []
		var accepted: TCPHandle?
		for handle in tcpListeners[listener.index].pending {
			switch tcpSockets[handle.index].current.state {
			case .synReceived: pending.append(handle)
			case .established, .closeWait:
				// FIN ends only the peer's sending half. Preserve buffered requests
				// and our reply path, as tailscale-rs v0.7.1 does (formerly difference
				// D11; see TCPStreams.md).
				if accepted == nil { accepted = handle } else { pending.append(handle) }
			default:
				// Failed handshakes and reset connections cannot become streams.
				tcpSockets[handle.index].connection.close()
				markTCPReleased(handle.index)
			}
		}
		tcpListeners[listener.index].pending = pending
		return accepted
	}

	func tcpState(_ handle: TCPHandle) throws(NetstackError) -> TCPState {
		try validateTCP(handle)
		return tcpSockets[handle.index].current.state
	}

	/// N14: whether a liveness budget closed this connection.
	func tcpTimedOut(_ handle: TCPHandle) -> Bool {
		guard Self.isValidTCP(handle, in: tcpSockets) else { return false }
		return tcpSockets[handle.index].current.timedOut
	}

	package func endpointsTCP(_ handle: TCPHandle) throws(NetstackError) -> (TCPEndpoint, TCPEndpoint) {
		try validateTCP(handle)
		guard let remote = tcpSockets[handle.index].current.remote else { throw .connectionReset }
		return (tcpSockets[handle.index].current.local, remote)
	}

	package mutating func setTCPNoDelay(
		_ handle: TCPHandle,
		enabled: Bool
	) throws(NetstackError) {
		try validateTCP(handle)
		tcpSockets[handle.index].connection.noDelay = enabled
	}

	package mutating func sendTCP(
		_ handle: TCPHandle,
		bytes: Span<UInt8>
	) throws(NetstackError) -> Int {
		try validateTCP(handle)
		return try tcpSockets[handle.index].connection.send(bytes)
	}

	package mutating func receiveTCP(
		_ handle: TCPHandle,
		maximumLength: Int?
	) throws(NetstackError) -> TCPRead<Packet> {
		try readTCP(handle, maximumLength: maximumLength, as: Packet.self)
	}

	package mutating func receiveTCPBytes(
		_ handle: TCPHandle,
		maximumLength: Int?
	) throws(NetstackError) -> TCPRead<[UInt8]> {
		try readTCP(handle, maximumLength: maximumLength, as: [UInt8].self)
	}

	mutating func readTCP<Buffer: SocketReceiveBuffer & ~Copyable>(
		_ handle: TCPHandle,
		maximumLength: Int?,
		as bufferType: Buffer.Type
	) throws(NetstackError) -> TCPRead<Buffer> {
		try validateTCP(handle)
		return try tcpSockets[handle.index].connection.receive(maximumLength: maximumLength, as: bufferType)
	}

	package mutating func closeTCP(_ handle: TCPHandle) throws(NetstackError) {
		try validateTCP(handle)
		tcpSockets[handle.index].connection.close()
	}

	func tcpSendIsDrained(_ handle: TCPHandle) throws(NetstackError) -> Bool {
		try validateTCP(handle)
		if tcpSockets[handle.index].current.acknowledgedLocalFIN { return true }
		if tcpSockets[handle.index].current.state == .closed {
			throw tcpSockets[handle.index].current.timedOut ? .timedOut : .connectionReset
		}
		return false
	}

	private mutating func markTCPReleased(_ index: Int) {
		tcpSockets[index].released = true
		releasedTCPCount += 1
	}

	mutating func releaseTCP(_ handle: TCPHandle) {
		do {
			try validateTCP(handle)
		} catch {
			// Release is idempotent, including after stack shutdown or slot reuse.
			// Never release a new connection through a stale generation.
			return
		}
		tcpSockets[handle.index].connection.close()
		tcpSockets[handle.index].connection.orphanRetries = configuration.tcpOrphanRetries
		tcpSockets[handle.index].connection.orphanLimit = configuration.tcpOrphanRetries
		tcpSockets[handle.index].connection.orphanFinWait2Timeout = configuration.tcpOrphanFinWait2Seconds.map {
			.seconds($0)
		}
		markTCPReleased(handle.index)
	}

	package mutating func closeTCPListener(_ handle: TCPHandle) throws(NetstackError) {
		try validateListener(handle)
		tcpListeners[handle.index].closed = true
		if tcpListeners[handle.index].catchAll != nil { tcpCatchAllCount -= 1 }
		releaseTCP(tcpListeners[handle.index].current)
		// Queued connections have no application stream to finish with FIN.
		// gVisor (tailscale.com v1.106.3 netstack, `closePendingAcceptableConnectionsLocked`)
		// and tailscale-rs (83331e53 `TcpListenCommand::Close`) reset both
		// half-open and established, unaccepted connections.
		for socket in tcpListeners[handle.index].pending {
			tcpSockets[socket.index].connection.abort()
			releaseTCP(socket)
		}
		tcpListeners[handle.index].pending.removeAll()
	}

	private func isValidTCP(_ handle: TCPHandle) -> Bool {
		Self.isValidTCP(handle, in: tcpSockets)
	}

	private func isValidListener(_ handle: TCPHandle) -> Bool {
		Self.isValidListener(handle, in: tcpListeners)
	}

	private static func isValidTCP(
		_ handle: TCPHandle,
		in sockets: borrowing UniqueArray<TCPSocketSlot>
	) -> Bool {
		handle.index >= 0 && handle.index < sockets.count
			&& sockets[handle.index].generation == handle.generation && !sockets[handle.index].released
	}

	private static func isValidListener(
		_ handle: TCPHandle,
		in listeners: [TCPListenerState]
	) -> Bool {
		listeners.indices.contains(handle.index)
			&& listeners[handle.index].generation == handle.generation && !listeners[handle.index].closed
	}

	private func validateTCP(_ handle: TCPHandle) throws(NetstackError) {
		guard isValidTCP(handle) else { throw .invalidSocket }
	}

	private func validateListener(_ handle: TCPHandle) throws(NetstackError) {
		guard isValidListener(handle) else { throw .invalidSocket }
	}

	/// A connection using the stack's configured buffers and timers. Only
	/// listening sockets bound their SYN-ACK retries.
	private func makeTCPConnection(
		local: TCPEndpoint,
		listening: Bool
	) -> TCPConnection {
		Self.makeTCPConnection(configuration: configuration, local: local, listening: listening)
	}

	/// Static over the configuration so per-socket callers do not copy the interface.
	static func makeTCPConnection(
		configuration: NetstackConfiguration,
		local: TCPEndpoint,
		listening: Bool
	) -> TCPConnection {
		var connection = TCPConnection(
			local: local,
			capacity: configuration.tcpBufferSize,
			receiveLimit: configuration.tcpDirectReceiveBufferLimit,
			transmitCapacity: configuration.tcpTransmitBufferSize,
			transmitLimit: configuration.tcpTransmitBufferLimit,
			minimumRetransmissionTimeout: configuration.tcpMinimumRetransmissionTimeout,
			outOfOrderRuns: configuration.tcpOutOfOrderRuns,
			synACKRetries: listening ? configuration.tcpSynACKRetries : nil,
			listening: listening
		)
		if let seconds = configuration.tcpTimeWaitSeconds { connection.timeWait = .seconds(seconds) }
		connection.retransmissionLimit = configuration.tcpRetransmissionRetries
		connection.retransmissionRetries = configuration.tcpRetransmissionRetries
		// Go's netstack enables keepalive only on connections it accepts.
		if listening { connection.keepalive = configuration.tcpAcceptedKeepalive }
		return connection
	}

	private mutating func insertTCP(_ connection: consuming TCPConnection) -> TCPHandle {
		let generation = nextTCPGeneration
		nextTCPGeneration += 1
		if releasedTCPCount > 0 {
			for index in 0..<tcpSockets.count
			where tcpSockets[index].released && tcpSockets[index].current.state == .closed
				&& tcpSockets[index].current.remote == nil
			{
				releasedTCPCount -= 1
				tcpSockets[index] = TCPSocketSlot(generation: generation, connection: consume connection)
				return TCPHandle(index: index, generation: generation)
			}
		}
		let index = tcpSockets.count
		tcpSockets.append(TCPSocketSlot(generation: generation, connection: consume connection))
		return TCPHandle(index: index, generation: generation)
	}

	private mutating func pumpTCPListeners() {
		for index in tcpListeners.indices where !tcpListeners[index].closed {
			let handle = tcpListeners[index].current
			let state = tcpSockets[handle.index].current.state
			if state == .listen { continue }
			if state == .synReceived || state == .established || state == .closeWait,
				tcpListeners[index].pending.count < configuration.tcpListenBacklog ?? .max
			{
				tcpListeners[index].pending.append(handle)
			} else if state == .synReceived || state == .established || state == .closeWait {
				// Backlog full: refuse with a reset rather than queue another pair of rings.
				tcpSockets[handle.index].connection.abort()
				markTCPReleased(handle.index)
			} else {
				releaseTCP(handle)
			}
			tcpListeners[index].current = insertTCP(
				Self.makeTCPConnection(configuration: configuration, local: tcpListeners[index].local, listening: true)
			)
		}
	}

	/// Reap failed connections even when the application has not
	/// called accept. Run only after lifecycle transitions; scanning a full
	/// backlog for every established data packet would penalize the hot path.
	private mutating func reapTCPListeners() {
		guard configuration.tcpListenBacklog != nil || configuration.tcpSynACKRetries != nil else { return }
		for index in tcpListeners.indices where !tcpListeners[index].closed {
			for pending in tcpListeners[index].pending.indices.reversed() {
				let handle = tcpListeners[index].pending[pending]
				let state = tcpSockets[handle.index].current.state
				if state == .synReceived || state == .established || state == .closeWait { continue }
				releaseTCP(handle)
				tcpListeners[index].pending.remove(at: pending)
			}
		}
	}

	/// With `service`, the destination is a Tailscale Service address: only its
	/// connections and Service listeners take segments, as Go's netstack
	/// intercepts only the Service ports it serves, and a segment none of them
	/// covers is dropped without a reset.
	mutating func processTCP(
		_ header: StackIPHeader,
		payload: Span<UInt8>,
		raw: Bool,
		service: Bool = false
	) -> UniqueArray<
		Packet
	> {
		var output = UniqueArray<Packet>()
		guard let segment = TCPSegment(header, bytes: payload) else { return output }
		let bytes = payload.extracting(segment.headerLength...)
		// An ordinary listener, even on the unspecified address, never takes a
		// Service connection.
		if let index = tcpSocketIndex(accepting: segment), !service || tcpSockets[index].current.state != .listen {
			let previousState = tcpSockets[index].current.state
			let sequence =
				previousState == .listen && segment.syn
				? initialTCPSequence(local: segment.destination, remote: segment.source) : 0
			if previousState == .listen, segment.syn {
				// The SYN-ACK built below advertises this window.
				tcpSockets[index].connection.receiveWindowLimit = receiveWindowLimit(toward: segment.source.address)
				// This listener slot takes the 4-tuple and may precede a hinted slot.
				tcpFlowHints.removeValue(forKey: TCPFlowKey(local: segment.destination, remote: segment.source))
			}
			if let reply = tcpSockets[index].connection.process(
				segment,
				payload: bytes,
				now: tcpNow,
				initialSequence: sequence
			) {
				appendTCPPacket(reply, to: &output)
			}
			let state = tcpSockets[index].current.state
			if state != previousState, state != .established, state != .synReceived { reapTCPListeners() }
			pumpTCPListeners()
			return output
		}
		if tcpCatchAllCount > 0, segment.syn, segment.acknowledgment == nil, !segment.rst,
			let listener = catchAllListener(for: segment.destination)
		{
			acceptCatchAll(segment, payload: bytes, into: listener, output: &output)
			return output
		}
		if !raw, !segment.rst, !service || serviceListener(for: segment.destination) != nil {
			appendTCPPacket(segment.resetReply(payloadLength: bytes.count), to: &output)
		}
		return output
	}

	/// The socket that owns `segment`: a connection bound to its 4-tuple wins over
	/// a listener. smoltcp takes the first match in slot order, so a retransmitted
	/// SYN could reach a listener placeholder reusing a lower slot, open a second
	/// connection and reset the first. Approved difference N5: <doc:TCPStreams#N5-segment-ownership>.
	private mutating func tcpSocketIndex(accepting segment: TCPSegment) -> Int? {
		// Each segment otherwise scans every socket: at 256 connections the scan
		// was 8% of receive CPU. A hint is the slot a
		// full scan last returned for the 4-tuple. It is used only while that slot
		// still accepts the segment, and is dropped whenever a new socket takes
		// the 4-tuple, so the result always equals the scan's lowest-slot match.
		// Small stacks keep the scan: a few comparisons cost less than hashing.
		guard tcpSockets.count > 16 else { return Self.scanTCPSocketIndex(in: tcpSockets, accepting: segment) }
		let key = TCPFlowKey(local: segment.destination, remote: segment.source)
		if let index = tcpFlowHints[key], Self.connection(at: index, in: tcpSockets, accepts: segment) {
			return index
		}
		let index = Self.scanTCPSocketIndex(in: tcpSockets, accepting: segment)
		if let index, tcpSockets[index].current.state != .listen {
			// Hints for finished connections are only dropped when looked up again.
			if tcpFlowHints.count >= 2 * tcpSockets.count { tcpFlowHints.removeAll(keepingCapacity: true) }
			tcpFlowHints[key] = index
		} else {
			tcpFlowHints.removeValue(forKey: key)
		}
		return index
	}

	/// Static over the socket table: as an instance method, every TCP segment
	/// copied the whole interface (about 580 bytes) to make this call.
	private static func scanTCPSocketIndex(
		in sockets: borrowing UniqueArray<TCPSocketSlot>,
		accepting segment: TCPSegment
	) -> Int? {
		var listener: Int?
		for index in 0..<sockets.count where sockets[index].current.accepts(segment) {
			guard sockets[index].current.state == .listen else { return index }
			if listener == nil { listener = index }
		}
		return listener
	}

	/// The hinted slot still holds a non-listening connection that accepts `segment`.
	private static func connection(
		at index: Int,
		in sockets: borrowing UniqueArray<TCPSocketSlot>,
		accepts segment: TCPSegment
	) -> Bool {
		index < sockets.count && sockets[index].current.state != .listen
			&& sockets[index].current.accepts(segment)
	}

	package mutating func pollTCP(now: Duration) -> UniqueArray<Packet> {
		tcpNow = now
		tcpPollChanged = false
		var output = UniqueArray<Packet>()
		for index in 0..<tcpSockets.count {
			// A quiet connection would send nothing: skipping it keeps a pass
			// proportional to the active connections, not to every socket.
			if !tcpPollsEverySocket, tcpSockets[index].isQuiet(at: now) { continue }
			if tcpSockets[index].current.remote != nil {
				// A forwarded connection is bound to the destination its client
				// addressed, never one of the stack's addresses.
				let local = tcpSockets[index].current.local.address
				if !addresses.contains(local), serviceAddresses[local] == nil, !tcpSockets[index].forwarded {
					tcpSockets[index].connection = Self.makeTCPConnection(
						configuration: configuration,
						local: tcpSockets[index].current.local,
						listening: false
					)
					tcpPollChanged = true
					continue
				}
			}
			let previousState = tcpSockets[index].current.state
			while let packet = tcpSockets[index].connection.poll(now: now, mtu: configuration.mtu) {
				appendTCPPacket(packet, to: &output)
			}
			tcpSockets[index].markQuiet()
			tcpPollChanged = tcpPollChanged || previousState != tcpSockets[index].current.state
		}
		if tcpPollChanged { reapTCPListeners() }
		pumpTCPListeners()
		guard releasedTCPCount > 0 else { return output }
		for index in 0..<tcpSockets.count
		where tcpSockets[index].released && tcpSockets[index].current.state == .closed
			&& tcpSockets[index].current.remote == nil
			&& tcpSockets[index].current.transmitted.capacity > 0
		{
			tcpSockets[index].connection.received = TCPReceiveBuffer(capacity: 0)
			tcpSockets[index].connection.transmitted = TCPByteBuffer(capacity: 0)
		}
		return output
	}

	private mutating func appendTCPPacket(
		_ packet: consuming Packet,
		to output: inout UniqueArray<Packet>
	) {
		// smoltcp advances the shared IPv4 fragment ID for every IP dispatch,
		// including unfragmented IPv6. Keep subsequent UDP/raw fragments in sync.
		if packet.count <= configuration.mtu {
			nextFragmentID &+= 1
			output.append(packet)
		} else if let header = StackIPHeader(packet.bytes) {
			var fragments = dispatch(header, payload: packet.bytes.extracting(header.payloadRange))
			fragments.edit { output.append(moving: &$0) }
		}
	}

	package var nextTCPDeadline: Duration? { Self.nextTCPDeadline(in: tcpSockets) }

	/// Static over the socket table so the runner does not copy the interface.
	static func nextTCPDeadline(in sockets: borrowing UniqueArray<TCPSocketSlot>) -> Duration? {
		var deadline: Duration?
		for index in 0..<sockets.count {
			// A quiet socket's pollWake includes every timer considered by
			// nextDeadline, even timers that cannot currently send. It can
			// rule a socket out, but cannot replace its exact deadline.
			if sockets[index].quiet {
				guard let wake = sockets[index].wake else { continue }
				if let deadline, wake >= deadline { continue }
			}
			if let next = sockets[index].current.nextDeadline, deadline == nil || next < deadline! {
				deadline = next
			}
		}
		return deadline
	}

	/// N15 (RFC 6528 §3): ISN = M + F(local, remote, secret), with M a 4 µs
	/// clock and F a keyed hash, as gVisor does. Unpredictable to an off-path
	/// sender yet monotonic for a reused 4-tuple. Without a secret, the
	/// wrapper's deterministic stream (below) is kept for reproducible tests.
	private mutating func initialTCPSequence(local: TCPEndpoint, remote: TCPEndpoint) -> UInt32 {
		guard let secret = tcpSequenceSecret else { return randomTCPSequence() }
		// Swift's Hasher is SipHash-1-3, seeded per process; the stack secret
		// keeps separate stacks in one process independent too.
		var hasher = Hasher()
		hasher.combine(secret)
		hasher.combine(local)
		hasher.combine(remote)
		let keyed = UInt32(truncatingIfNeeded: hasher.finalize())
		let ticks = UInt32(truncatingIfNeeded: tcpNow.nonnegativeWholeMicroseconds / 4)
		return keyed &+ ticks
	}

	private mutating func randomTCPSequence() -> UInt32 {
		// The wrapper uses Interface Config's seed zero. Construction consumes one
		// u16 for its IPv4 fragment id, then TCP uses the same sPCG32 stream.
		tcpRandomState = tcpRandomState &* 0xbb2e_fcec_3c39_611d &+ 0x7590_ef39
		return UInt32(truncatingIfNeeded: tcpRandomState >> (29 - (tcpRandomState >> 61)))
	}
}
