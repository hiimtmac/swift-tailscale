// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore
package import Tunnel

package struct LocalPacket: Sendable {
	package let peer: PeerID
	package let bytes: ByteBuffer
}
