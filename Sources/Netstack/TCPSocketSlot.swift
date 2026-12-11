// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

struct TCPSocketSlot: ~Copyable {
	let generation: UInt64
	var released = false
	/// Accepted for a destination the stack does not own (exit-node forwarding),
	/// so address removal does not reset it.
	var forwarded = false
	var connection: TCPConnection
}
