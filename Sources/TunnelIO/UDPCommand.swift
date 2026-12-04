// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore
package import Tunnel

/// Copyable NIO buffers exist only at the task/socket boundary. Protocol storage
/// remains uniquely owned by Endpoint. An unconfigured peer has no route.
package enum UDPCommand: Sendable {
	case send(PeerID, ByteBuffer)
	case setAddress(PeerID, SocketAddress)
	case stop
}
