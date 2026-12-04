// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Flows a UDP flow acceptor has not yet handed out: sockets bound to a
/// forwarded destination and connected to the client that first sent to it.
struct UDPFlowAcceptorState {
	let generation: UInt64
	var pending: [UDPSocketHandle] = []
	var closed = false
}

/// An open flow acceptor; a stale handle cannot reach a reused slot.
package struct UDPFlowAcceptorHandle: Sendable, Equatable {
	let index: Int
	let generation: UInt64
}
