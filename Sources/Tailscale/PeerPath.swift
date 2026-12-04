// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The path a node currently sends a peer's packets on, as `tailscale status`
/// reports it with Go's `CurAddr` and `Relay`.
public enum PeerPath: Sendable, Equatable {
	/// Directly over UDP, to this endpoint of the peer. Path discovery selected
	/// it and the peer answered recently enough to keep it trusted.
	case direct(SocketEndpoint)
	/// Through the peer's home DERP relay region.
	case relay(region: Int)
}
