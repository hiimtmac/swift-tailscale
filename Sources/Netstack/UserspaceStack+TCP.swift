// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Compatibility
import Tunnel

extension UserspaceStack {
	package func withTCPConnection<R: Sendable>(
		from local: TCPEndpoint,
		to remote: TCPEndpoint,
		body: @Sendable (borrowing TCPStream) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await waitForRunner()
		let handle = try interface.connectTCP(from: local, to: remote)
		defer {
			interface.releaseTCP(handle)
			tcpChanged()
		}
		tcpChanged()
		try await waitForTCPConnection(handle)
		return try await body(TCPStream(stack: self, handle: handle, local: local, remote: remote))
	}

	/// Suspends until an outgoing connection's handshake completes. The peer's FIN
	/// can arrive before this task resumes: CLOSE_WAIT still has buffered data to
	/// read and an open sending half, as in tailscale-rs `check_conn`.
	func waitForTCPConnection(_ handle: TCPHandle) async throws(NetstackError) {
		while true {
			try checkSocketOperation()
			switch try interface.tcpState(handle) {
			case .established, .closeWait: return
			case .synSent, .synReceived: await waitForSocketChange(.connect(handle))
			default: throw interface.tcpTimedOut(handle) ? .timedOut : .connectionReset
			}
		}
	}

	package func withTCPListener<R: Sendable>(
		at local: TCPEndpoint,
		body: @Sendable (borrowing TCPListener) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await waitForRunner()
		let handle = try interface.listenTCP(at: local)
		defer {
			do {
				try interface.closeTCPListener(handle)
			} catch {
				// The only failure is an invalid handle after global stack shutdown
				// has already released this scope's uniquely owned listener.
			}
			tcpChanged()
		}
		return try await body(TCPListener(stack: self, handle: handle, local: local))
	}

	func withAcceptedTCP<R: Sendable>(
		_ listener: TCPHandle,
		body: @Sendable (borrowing TCPStream) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		while true {
			try checkSocketOperation()
			if let handle = try interface.acceptTCP(listener) {
				defer {
					interface.releaseTCP(handle)
					tcpChanged()
				}
				let (local, remote) = try interface.endpointsTCP(handle)
				return try await body(TCPStream(stack: self, handle: handle, local: local, remote: remote))
			}
			// Accept may have closed a failed pending connection.
			wake?.yield()
			await waitForSocketChange(.accept(listener))
		}
	}

	func sendTCP(
		_ handle: TCPHandle,
		bytes: borrowing Packet
	) async throws(NetstackError) -> Int {
		while true {
			try checkSocketOperation()
			let count = try interface.sendTCP(handle, bytes: bytes.bytes)
			if count > 0 {
				tcpChanged()
				return count
			}
			// An empty send completes at once; only a full ring waits.
			if bytes.count == 0 { return 0 }
			await waitForSocketChange(.send(handle))
		}
	}

	func sendTCP(
		_ handle: TCPHandle,
		bytes: [UInt8],
		from offset: Int
	) async throws(NetstackError) -> Int {
		while true {
			try checkSocketOperation()
			// The array owns storage across suspension. Its Span is borrowed only
			// for this synchronous copy into the TCP ring, never across an await.
			let count = try interface.sendTCP(handle, bytes: bytes.span.extracting(offset...))
			if count > 0 {
				tcpChanged()
				return count
			}
			if offset == bytes.count { return 0 }
			await waitForSocketChange(.send(handle))
		}
	}

	func receiveTCP(
		_ handle: TCPHandle,
		maximumLength: Int?
	) async throws(NetstackError) -> Packet? {
		try await readTCP(handle, maximumLength: maximumLength, as: Packet.self)
	}

	func sendTCP<Buffer: SocketSendBuffer>(
		_ handle: TCPHandle,
		buffer: Buffer,
		from offset: Int
	) async throws(NetstackError) -> Int {
		while true {
			try checkSocketOperation()
			let count = try interface.sendTCP(handle, bytes: buffer.bytes.extracting(offset...))
			if count > 0 {
				tcpChanged()
				return count
			}
			if offset == buffer.bytes.count { return 0 }
			await waitForSocketChange(.send(handle))
		}
	}

	/// Copies what fits in the transmit ring now, without waiting for capacity,
	/// like a socket write that hands bytes to the kernel. Used for the final
	/// handoff when a stream's owner closes, so it does not check cancellation.
	func sendTCPAvailable<Buffer: SocketSendBuffer>(
		_ handle: TCPHandle,
		buffer: Buffer,
		from offset: Int
	) throws(NetstackError) -> Int {
		try checkOpen()
		guard offset < buffer.bytes.count else { return 0 }
		let count = try interface.sendTCP(handle, bytes: buffer.bytes.extracting(offset...))
		if count > 0 { tcpChanged() }
		return count
	}

	func receiveTCPBytes(
		_ handle: TCPHandle,
		maximumLength: Int?
	) async throws(NetstackError) -> [UInt8]? {
		try await readTCP(handle, maximumLength: maximumLength, as: [UInt8].self)
	}

	func readTCP<Buffer: SocketReceiveBuffer & ~Copyable>(
		_ handle: TCPHandle,
		maximumLength: Int?,
		as bufferType: Buffer.Type
	) async throws(NetstackError) -> Buffer? {
		while true {
			try checkSocketOperation()
			switch try interface.readTCP(handle, maximumLength: maximumLength, as: bufferType) {
			case .waiting: await waitForSocketChange(.receive(handle, maximumLength: maximumLength))
			case .finished: return nil
			case .data(let packet):
				tcpChanged()
				return packet
			}
		}
	}

	/// Returns once the peer's FIN or a reset ends receiving. Buffered bytes
	/// stay for the stream's reader.
	func waitForTCPReceiveClosed(_ handle: TCPHandle) async throws(NetstackError) {
		while true {
			try checkSocketOperation()
			if interface.socketWaitIsReady(.receiveClosed(handle)) { return }
			await waitForSocketChange(.receiveClosed(handle))
		}
	}

	func setTCPNoDelay(
		_ handle: TCPHandle,
		enabled: Bool
	) throws(NetstackError) {
		try checkSocketOperation()
		try interface.setTCPNoDelay(handle, enabled: enabled)
		// Changing the option may release a short write already in the ring.
		tcpChanged()
	}

	func finishSendingTCP(_ handle: TCPHandle) throws(NetstackError) {
		try checkSocketOperation()
		try interface.closeTCP(handle)
		tcpChanged()
	}

	func waitForTCPSendDrained(_ handle: TCPHandle) async throws(NetstackError) {
		while true {
			try checkSocketOperation()
			if try interface.tcpSendIsDrained(handle) { return }
			await waitForSocketChange(.sendDrained(handle))
		}
	}

	/// Suspends socket operations until the runner starts, failing once the
	/// stack closes. Shared by the TCP and UDP socket entry points.
	func waitForRunner() async throws(NetstackError) {
		while !started {
			try checkSocketOperation()
			await waitForSocketChange()
		}
		try checkSocketOperation()
	}

	func tcpChanged() {
		socketsNeedPoll = true
		wake?.yield()
		signalSocketChange()
	}

	var openTCPSocketCount: Int {
		var count = 0
		for index in 0..<interface.tcpSockets.count where !interface.tcpSockets[index].released {
			count += 1
		}
		return count
	}

	/// Resets congestion state and resizes offered receive windows for TCP
	/// connections to `addresses` after their peer's underlay path changed.
	package func pathChanged(
		direct: Bool,
		toward addresses: [IPAddress]
	) {
		interface.setDirectPath(direct, toward: addresses)
		// A fallback to the relay means the direct path stopped answering, so its
		// flight is lost; a move to a direct path leaves relayed data arriving.
		interface.resetCongestion(toward: addresses, flightLost: !direct)
		// A larger offered window is announced by the runner's next poll.
		tcpChanged()
	}

	/// Resets congestion state for TCP connections to `addresses` after their
	/// peer's underlay path changed between relay and direct.
	package func resetCongestion(toward addresses: [IPAddress]) {
		// Mutate inside StackInterface: a nested element mutation through the actor's
		// stored ~Copyable property freed the connection's live ring under Swift 6.4.1
		// (ASan heap-use-after-free).
		interface.resetCongestion(toward: addresses)
	}
}
