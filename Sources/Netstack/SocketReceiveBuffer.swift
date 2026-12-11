// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An owned result copied once from reusable socket storage. Internal packet
/// consumers retain framing room; application arrays need only payload bytes.
package protocol SocketReceiveBuffer: ~Copyable, Sendable {
	/// Own all input bytes independently of the source; count must equal bytes.count.
	init(copying bytes: Span<UInt8>)
	var count: Int { get }
}
