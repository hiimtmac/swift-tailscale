// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
import Synchronization

extension TailscaleNode {
	/// Resolves the hostname through this node before opening the transport.
	/// Keep the original hostname in the application for TLS/HTTP; the stream's
	/// remote endpoint is numeric. For `.any`, a name outside the tailnet
	/// with addresses in both families races them as Go's
	/// embedded dialer does: IPv6 first, IPv4 after 300 ms or as soon as IPv6
	/// fails; the first connection wins. Tailnet names have one address. The
	/// body runs once, on the winner, and is not retried.
	public func withTCPConnection<R: Sendable, E: Error>(
		to hostname: String,
		port: UInt16,
		family: IPAddressFamily = .any,
		body: @Sendable (borrowing TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let stream: TCPStream
		do throws(NodeError) {
			let candidates = try await resolveCandidates(hostname, family: family, bothFamilies: true)
			guard !candidates.isEmpty else { throw .nameNotFound }
			let remotes = candidates.map { SocketEndpoint(address: $0, port: port) }
			stream = remotes.count == 1 ? try await openTCPStream(to: remotes[0]) : try await raceTCPStreams(remotes)
		} catch {
			throw .operation(error)
		}
		return try await stream.withScope(body: body)
	}

	/// Go's `userDialFallbackDelay`, after `net.Dialer`: how long a hostname
	/// dial waits on one address before also trying the next.
	static let connectionFallbackDelay = Duration.milliseconds(300)

	/// Go's `netx.RaceDial`: the first address at once, each next one after
	/// ``connectionFallbackDelay`` or as soon as the previous attempt fails.
	/// The first connection wins; the others are cancelled, and any that
	/// connected anyway are closed. All failing throws the first failure.
	/// Tests pass a long `delay` to tell "did not wait" from scheduling latency.
	func raceTCPStreams(
		_ remotes: [SocketEndpoint],
		delay: Duration = connectionFallbackDelay
	) async throws(NodeError) -> TCPStream {
		let sleep = timers.sleep
		let started = remotes.map { _ in AsyncStream<Void>.makeStream() }
		let failed = remotes.map { _ in AsyncStream<Void>.makeStream() }
		let (winner, losers, firstError) = await withTaskGroup(of: ConnectionAttempt.self) { group in
			for (index, remote) in remotes.enumerated() {
				let turn = index == 0 ? nil : (started: started[index - 1].stream, failed: failed[index - 1].stream)
				let (begin, fail) = (started[index].continuation, failed[index].continuation)
				group.addTask {
					if let turn { await Self.waitForTurn(turn.started, turn.failed, delay: delay, sleep: sleep) }
					begin.finish()
					guard !Task.isCancelled else { return .failed(.cancelled) }
					do throws(NodeError) {
						return try await .connected(StreamBox(self.openTCPStream(to: remote)))
					} catch {
						fail.finish()
						return .failed(error)
					}
				}
			}
			var winner: StreamBox?
			var losers: [StreamBox] = []
			var firstError: NodeError?
			for await attempt in group {
				switch attempt {
				case .connected(let box):
					if winner == nil {
						winner = box
						group.cancelAll()
					} else {
						losers.append(box)
					}
				case .failed(let error):
					if error != .cancelled { firstError = firstError ?? error }
				}
			}
			return (winner, losers, firstError)
		}
		for loser in losers {
			// A connection nobody uses; a failure to close it changes nothing.
			if let stream = loser.take() { try? await stream.close() }
		}
		if let stream = winner?.take() { return stream }
		throw firstError ?? (Task.isCancelled ? .cancelled : .connectionReset)
	}

	/// Returns once the previous attempt has started and then either failed or
	/// run for `delay`.
	private static func waitForTurn(
		_ started: AsyncStream<Void>,
		_ failed: AsyncStream<Void>,
		delay: Duration,
		sleep: @escaping @Sendable (Duration) async throws(CancellationError) -> Void
	) async {
		var begun = started.makeAsyncIterator()
		_ = await begun.next()
		await withTaskGroup(of: Void.self) { group in
			// Cancellation ends the wait like the delay does.
			group.addTask { try? await sleep(delay) }
			group.addTask {
				var failure = failed.makeAsyncIterator()
				_ = await failure.next()
			}
			_ = await group.next()
			group.cancelAll()
		}
	}

	public func withUDPSocket<R: Sendable, E: Error>(
		at local: SocketEndpoint,
		body: @Sendable (borrowing UDPSocket) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let socket: UDPSocket
		do {
			let (stack, lifetime) = try await readyStack()
			socket = try await UDPSocket(
				stack.openUDPSocket(at: .init(address: local.address.raw, port: local.port)),
				lifetime: lifetime
			)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await socket.withScope(body: body)
	}

	public func withTCPListener<R: Sendable, E: Error>(
		at local: SocketEndpoint,
		body: @Sendable (borrowing TCPListener) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let (stack, lifetime): (UserspaceStack, SocketLifetime)
		do {
			(stack, lifetime) = try await readyStack()
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await withTCPListener(at: local, on: stack, lifetime: lifetime, body: body)
	}

	private func withTCPListener<R: Sendable, E: Error>(
		at local: SocketEndpoint,
		on stack: UserspaceStack,
		lifetime: SocketLifetime,
		body: @Sendable (borrowing TCPListener) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let listener: TCPListener
		do {
			listener = try await TCPListener(
				stack.openTCPListener(at: .init(address: local.address.raw, port: local.port)),
				lifetime: lifetime
			)
		} catch {
			// A restart can close the stack between obtaining and using it.
			if lifetime.error(error) == .restarted {
				throw .operation(.restarted)
			}
			throw .operation(.service(error, in: .stack))
		}
		return try await listener.withScope(body: body)
	}

	/// Like ``withTCPListener(at:body:)``, but when a runtime restart (a node-key
	/// regeneration or ``logout()``) closes the listener, opens it again at the
	/// same endpoint and runs `body` with the new listener. Any other
	/// failure, cancellation or a normal return ends it.
	@_spi(AdapterSupport) public func withTCPListenerAcrossRestarts<E: Error>(
		at local: SocketEndpoint,
		body: @Sendable (borrowing TCPListener) async throws(E) -> Void
	) async throws(SocketScopeError<E>) {
		try await repeatingAcrossRestarts { () async throws(SocketScopeError<E>) in
			try await withTCPListener(at: local, body: body)
		}
	}

	/// The same on `port` at every tailnet address this node has, with `body`
	/// running for each listener at once. A new login can add, change or remove
	/// addresses, so after a restart all listeners close and the addresses are
	/// read again. The first failure cancels the other listeners. Throws
	/// `unaddressable` when the node has no address.
	@_spi(AdapterSupport) public func withTCPListenersAcrossRestarts<E: Error>(
		port: UInt16,
		body: @escaping @Sendable (borrowing TCPListener) async throws(E) -> Void
	) async throws(SocketScopeError<E>) {
		try await repeatingAcrossRestarts { () async throws(SocketScopeError<E>) in
			let network: ListenerNetwork
			do throws(NodeError) { network = try await listenerNetwork() } catch { throw .operation(error) }
			try await withTCPListeners(port: port, on: network, body: body)
		}
	}

	/// One runtime's stack with the addresses it owns.
	struct ListenerNetwork: Sendable {
		let stack: UserspaceStack
		let lifetime: SocketLifetime
		let addresses: [IPAddress]
	}

	/// Read in one actor step, so a restart cannot pair the old login's addresses
	/// with the new stack, which would listen on them although it does not own them.
	func listenerNetwork() async throws(NodeError) -> ListenerNetwork {
		let (stack, lifetime) = try await readyStack()
		let addresses = [selfInfo?.ipv4Address, selfInfo?.ipv6Address].compactMap(\.self)
		guard !addresses.isEmpty else { throw .unaddressable }
		return ListenerNetwork(stack: stack, lifetime: lifetime, addresses: addresses)
	}

	/// Listens on every address of `network`; fails with `restarted` once its
	/// runtime has been replaced.
	func withTCPListeners<E: Error>(
		port: UInt16,
		on network: ListenerNetwork,
		body: @escaping @Sendable (borrowing TCPListener) async throws(E) -> Void
	) async throws(SocketScopeError<E>) {
		let failure = await withTaskGroup(of: SocketScopeError<E>?.self) { group in
			for address in network.addresses {
				group.addTask {
					do throws(SocketScopeError<E>) {
						try await self.withTCPListener(
							at: .init(address: address, port: port),
							on: network.stack,
							lifetime: network.lifetime,
							body: body
						)
						return nil
					} catch {
						return error
					}
				}
			}
			var first: SocketScopeError<E>?
			for await failure in group {
				guard first == nil, let failure else { continue }
				first = failure
				group.cancelAll()
			}
			return first
		}
		if let failure { throw failure }
	}

	private func repeatingAcrossRestarts<E: Error>(
		_ listen: () async throws(SocketScopeError<E>) -> Void
	) async throws(SocketScopeError<E>) {
		var restarts = state.restartCount
		while true {
			do throws(SocketScopeError<E>) {
				try await listen()
				return
			} catch {
				// The count rises before a restart closes the old stack's sockets.
				// Only a failure that reports this listener's restart is retried; an
				// unrelated body or cleanup error during a restart still propagates.
				guard Self.interruptedByRestart(error), state.restartCount > restarts, !Task.isCancelled,
					phase == .running
				else { throw error }
				restarts = state.restartCount
			}
		}
	}

	/// Whether a listener scope ended because a restart closed its stack: its
	/// open or accept reported ``NodeError/restarted``, directly or from a body
	/// that propagated the accept's error, and any cleanup failure is the same.
	private static func interruptedByRestart<E: Error>(_ error: SocketScopeError<E>) -> Bool {
		func restarted(_ error: any Error) -> Bool {
			switch error {
			case let error as NodeError: error == .restarted
			case let error as SocketScopeError<any Error>: interruptedByRestart(error)
			case let error as SocketScopeError<Never>: interruptedByRestart(error)
			case let error as SocketScopeError<NodeError>: interruptedByRestart(error)
			default: false
			}
		}
		switch error {
		case .operation(let failure): return failure == .restarted
		case .body(let failure): return restarted(failure)
		case .bodyAndCleanup(let failure, let cleanup): return restarted(failure) && cleanup == .restarted
		}
	}

	public func withTCPConnection<R: Sendable, E: Error>(
		to remote: SocketEndpoint,
		body: @Sendable (borrowing TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let stream: TCPStream
		do {
			stream = try await openTCPStream(to: remote)
		} catch {
			throw .operation(error)
		}
		return try await stream.withScope(body: body)
	}

	/// A connection to `remote`, not yet scoped.
	private func openTCPStream(to remote: SocketEndpoint) async throws(NodeError) -> TCPStream {
		do {
			let (stack, lifetime) = try await readyStack()
			// A tailnet without this family's address cannot dial it; that is not a
			// malformed control response.
			let local = try await selfNode()
			guard let address = remote.address.isIPv4 ? local.ipv4Address : local.ipv6Address else {
				throw NodeError.unaddressable
			}
			// An internet destination fails at once while the selected exit node
			// is unusable, rather than waiting for dropped SYNs to time out.
			try checkInternetRoute(to: remote.address)
			// Rust's random dynamic range, skipping ports already in use; Rust
			// leaves collision-aware allocation as an open TODO.
			return try await TCPStream(
				stack.openTCPConnection(
					fromAddress: address.raw,
					to: .init(address: remote.address.raw, port: remote.port)
				),
				lifetime: lifetime
			)
		} catch {
			throw .service(error, in: .stack)
		}
	}

	/// A UDP socket on a free dynamic port of `address`, for the node's own
	/// forwarded lookups.
	func withEphemeralUDPSocket<R: Sendable>(
		on address: IPAddress,
		body: @Sendable (borrowing UDPSocket) async throws(NodeError) -> R
	) async throws(NodeError) -> R {
		let socket: UDPSocket
		do {
			let (stack, lifetime) = try await readyStack()
			socket = try await UDPSocket(stack.openUDPSocket(onAddress: address.raw), lifetime: lifetime)
		} catch {
			throw .service(error, in: .stack)
		}
		do {
			return try await socket.withScope(body: body)
		} catch {
			switch error {
			case .operation(let error), .body(let error), .bodyAndCleanup(let error, _): throw error
			}
		}
	}

	/// The stack and the lifetime its sockets share, read together.
	func readyStack() async throws(NodeError) -> (UserspaceStack, SocketLifetime) {
		try await waitForMap()
		guard let stack else { throw .stopped }
		return (stack, socketLifetime)
	}
}

/// One attempt of a raced connection.
private enum ConnectionAttempt: Sendable {
	case connected(StreamBox)
	case failed(NodeError)
}

/// Carries a connected stream, which cannot be copied, out of its attempt.
private final class StreamBox: Sendable {
	private let stream: Mutex<TCPStream?>

	init(_ stream: consuming TCPStream) {
		self.stream = Mutex(stream)
	}

	func take() -> TCPStream? {
		stream.withLock { $0.take() }
	}
}
