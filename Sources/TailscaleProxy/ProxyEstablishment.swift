// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One accepted connection's progress. The client handshake and the tailnet dial
/// have separate deadlines: a first dial to a peer that has not yet learned this
/// node can need WireGuard's five-second handshake retry.
///
/// Each phase ends once, here: a deadline expires a phase only while it is
/// still current, and a phase that has expired cannot then succeed, so a dial
/// that completes after its deadline is refused rather than published.
actor ProxyEstablishment<Instant: InstantProtocol> {
	enum Phase: Sendable {
		case handshake
		case dialing(deadline: Instant)
		case connected
		case expired
	}

	private(set) var phase = Phase.handshake

	var connected: Bool {
		if case .connected = phase { return true }
		return false
	}

	/// False if the handshake has already expired.
	func beginDial(deadline: Instant) -> Bool {
		guard case .handshake = phase else { return false }
		phase = .dialing(deadline: deadline)
		return true
	}

	/// False if the dial has already expired.
	func complete() -> Bool {
		guard case .dialing = phase else { return false }
		phase = .connected
		return true
	}

	/// True if the handshake was still in progress and has now expired.
	func expireHandshake() -> Bool {
		guard case .handshake = phase else { return false }
		phase = .expired
		return true
	}

	/// True if the dial was still in progress and has now expired.
	func expireDial() -> Bool {
		guard case .dialing = phase else { return false }
		phase = .expired
		return true
	}
}
