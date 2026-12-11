// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: consumed more than once
func twice(_ state: consuming HMACBlake2s256) -> UInt8 {
	let first = state.finalize()
	let second = state.finalize()
	return first[0] ^ second[0]
}
