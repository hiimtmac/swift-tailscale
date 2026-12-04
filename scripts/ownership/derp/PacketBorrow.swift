// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP

@_lifetime(borrow packet)
func valid(_ packet: borrowing ReceivedPacket) -> Span<UInt8> {
	packet.payload
}
