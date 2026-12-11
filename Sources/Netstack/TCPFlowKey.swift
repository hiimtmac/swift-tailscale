// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A TCP connection's 4-tuple, as seen from this stack.
struct TCPFlowKey: Hashable {
	let local: TCPEndpoint
	let remote: TCPEndpoint
}
