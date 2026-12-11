// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

/// A decoded proxy request event; see ``SOCKSDecoder``.
@_spi(AdapterSupport) public enum ProxyMessage: Sendable, Equatable {
	/// Bytes to send back before the request completes, such as a method choice.
	case reply(ByteBuffer)
	/// A final rejection to send before closing.
	case reject(ByteBuffer)
	case connect(ProxyDestination)
	/// A SOCKS5 UDP ASSOCIATE request, decoded only when the decoder allows it.
	case associate(ProxyDestination)
	/// Tunnel bytes after the request.
	case bytes(ByteBuffer)
}
