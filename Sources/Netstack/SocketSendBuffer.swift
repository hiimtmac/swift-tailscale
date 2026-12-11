// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned storage may cross an actor suspension; its view is borrowed only for
/// the synchronous copy into the socket ring. No view survives an await.
package protocol SocketSendBuffer: Sendable {
	var bytes: Span<UInt8> { borrowing get }
}
