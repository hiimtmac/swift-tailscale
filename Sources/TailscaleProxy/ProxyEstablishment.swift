// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One accepted connection's progress. The client handshake and the tailnet dial
/// have separate deadlines: a first dial to a peer that has not yet learned this
/// node can need WireGuard's five-second handshake retry.
actor ProxyEstablishment<Instant: InstantProtocol> {
	enum Phase: Sendable {
		case handshake
		case dialing(deadline: Instant)
		case connected
	}

	private(set) var phase = Phase.handshake

	var connected: Bool {
		if case .connected = phase { return true }
		return false
	}

	func beginDial(deadline: Instant) {
		if case .handshake = phase { phase = .dialing(deadline: deadline) }
	}

	func complete() {
		phase = .connected
	}
}
