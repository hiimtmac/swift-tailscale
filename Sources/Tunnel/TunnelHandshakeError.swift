// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Noise

package enum TunnelHandshakeError: Error, Equatable {
	case invalidMessage
	case invalidMAC
	case timeout
	case wrongState
	case wrongPeer
	case wrongReceiver
	case replayedTimestamp
	/// A classic message for a hybrid handshake or the reverse; tailscale/wireguard-go
	/// has no fallback between the two.
	case wrongHandshakeType
	case noise(HandshakeError)
}
