// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tunnel

func valid(_ state: inout Handshake<SuspendingClock>) -> Bool {
	let active = state.isActive
	state.abandon()
	return active
}
