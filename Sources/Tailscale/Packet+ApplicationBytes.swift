// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tunnel

extension Packet {
	/// Finish the borrowed byte access before the caller's asynchronous handoff.
	func byteBuffer() -> ByteBuffer {
		var buffer = ByteBuffer()
		buffer.writeBytes(bytes.bytes)
		return buffer
	}
}
