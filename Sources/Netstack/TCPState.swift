// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

enum TCPState: String, Sendable {
	case closed, listen, synSent, synReceived, established
	case finWait1, finWait2, closing, timeWait, closeWait, lastAck

	// Measured inlining folds repeated state checks in TCPConnection.poll.
	@inline(always)
	var sendsSYN: Bool { self == .synSent || self == .synReceived }
	@inline(always)
	var sendsFIN: Bool { self == .finWait1 || self == .closing || self == .lastAck }
	@inline(always)
	var maySend: Bool { self == .established || self == .closeWait }
	@inline(always)
	var mayReceive: Bool { self == .established || self == .finWait1 || self == .finWait2 }
	/// N17: states after the handshake in which RFC 5961 §4 answers any SYN with
	/// a challenge ACK. TIME-WAIT keeps its existing handling.
	@inline(always)
	var challengesSYN: Bool {
		switch self {
		case .established, .finWait1, .finWait2, .closing, .closeWait, .lastAck: true
		default: false
		}
	}
}

/// RFC 9293 serial arithmetic. Live windows stay below half the sequence space.
func tcpBefore(
	_ lhs: UInt32,
	_ rhs: UInt32
) -> Bool {
	Int32(bitPattern: lhs &- rhs) < 0
}

func tcpAfter(
	_ lhs: UInt32,
	_ rhs: UInt32
) -> Bool {
	tcpBefore(rhs, lhs)
}
