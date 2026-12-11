// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum MessageType: UInt8, Sendable {
	case ping = 1
	case pong = 2
	case callMeMaybe = 3
	// Recognized identifiers only, matching Rust; no UDP relay implementation.
	case bindUDPRelayEndpoint = 4
	case bindUDPRelayEndpointChallenge = 5
	case bindUDPRelayEndpointAnswer = 6
	case callMeMaybeVia = 7
	case allocateUDPRelayEndpointsRequest = 8
	case allocateUDPRelayEndpointsResponse = 9
}
