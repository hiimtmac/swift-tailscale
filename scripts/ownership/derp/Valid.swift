// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP

func valid(_ state: inout ClientHandshake) -> Bool {
	let ready = state.canSend
	state.fail()
	return ready
}
