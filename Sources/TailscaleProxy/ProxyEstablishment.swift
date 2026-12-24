// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One accepted connection's progress. The client handshake and the tailnet dial
/// have separate deadlines: a first dial to a peer that has not yet learned this
/// node can need WireGuard's five-second handshake retry.
///
/// Each phase ends once, here. Every transition reads the clock, so a phase
/// cannot succeed at or after its deadline even when the task that closes
/// expired connections has not run yet: a late dial is refused, not published.
actor ProxyEstablishment<C: Clock<Duration>> {
	enum Phase: Sendable {
		case handshake(deadline: C.Instant)
		case dialing(deadline: C.Instant)
		case connected
		case expired
	}

	private let clock: C
	private(set) var phase: Phase

	init(
		clock: C,
		handshakeDeadline: C.Instant
	) {
		self.clock = clock
		phase = .handshake(deadline: handshakeDeadline)
	}

	var connected: Bool {
		if case .connected = phase { return true }
		return false
	}

	/// Starts the dial, which may take `timeout`. False if the handshake has expired.
	func beginDial(timeout: Duration) -> Bool {
		guard case .handshake = phase, !expire() else { return false }
		phase = .dialing(deadline: clock.now.advanced(by: timeout))
		return true
	}

	/// False if the dial has expired.
	func complete() -> Bool {
		guard case .dialing = phase, !expire() else { return false }
		phase = .connected
		return true
	}

	/// Ends the current phase if its deadline has passed. True once expired.
	func expire() -> Bool {
		switch phase {
		case .handshake(let deadline), .dialing(let deadline):
			guard clock.now >= deadline else { return false }
			phase = .expired
			return true
		case .connected: return false
		case .expired: return true
		}
	}
}
