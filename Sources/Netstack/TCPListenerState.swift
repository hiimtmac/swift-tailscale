// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

struct TCPListenerState {
	let local: TCPEndpoint
	let generation: UInt64
	var current: TCPHandle
	var pending: [TCPHandle] = []
	var closed = false
	/// Set for a catch-all listener, whose `current` placeholder binds port 0
	/// and so never matches a segment.
	var catchAll: TCPCatchAllScope?
}
