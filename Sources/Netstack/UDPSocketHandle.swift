// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A generation prevents a suspended operation from accessing a reused slot.
package struct UDPSocketHandle: Sendable, Equatable {
	let index: Int
	let generation: UInt64
}
