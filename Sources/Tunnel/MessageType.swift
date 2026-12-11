// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum MessageType: UInt8, Sendable {
	case handshakeInitiation = 1
	case handshakeResponse = 2
	case cookieReply = 3
	case transportData = 4

	/// Exact size for fixed messages; prefix size for transport data.
	package var encodedSize: Int {
		switch self {
		case .handshakeInitiation: 148
		case .handshakeResponse: 92
		case .cookieReply: 64
		case .transportData: 16
		}
	}
}
