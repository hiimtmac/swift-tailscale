// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct TCPHandle: Sendable, Equatable {
	let index: Int
	let generation: UInt64
}
