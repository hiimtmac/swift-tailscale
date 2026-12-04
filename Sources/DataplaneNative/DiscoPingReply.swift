// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Transport

package import struct Disco.Endpoint

/// How an application ping reached the peer: Go's `tailscale ping` reports a
/// direct endpoint or the DERP region that relayed it.
package enum DiscoPingPath: Sendable, Equatable {
	case direct(Endpoint)
	case relay(region: UInt32)
}

/// The Pong answering one application ping request.
package struct DiscoPingReply: Sendable, Equatable {
	package let request: UInt64
	package let peer: PeerID
	package let path: DiscoPingPath
	package let latency: Duration
}
