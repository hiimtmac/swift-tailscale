// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tunnel

extension Packet: SocketReceiveBuffer {
	package init(copying bytes: Span<UInt8>) {
		self.init(bytes)
	}
}
