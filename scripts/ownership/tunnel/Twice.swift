// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: consumed more than once
import Tunnel

func invalid(
	_ received: consuming ReceivedHandshake,
	state: inout Handshake<SuspendingClock>
) throws {
	_ = try state.respond(to: received, senderID: SessionID(1), psk: InlineArray(repeating: 0))
	_ = try state.respond(to: received, senderID: SessionID(2), psk: InlineArray(repeating: 0))
}
