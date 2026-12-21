// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// The connections a catch-all listener accepts: SYNs that no listener or
/// connection owns.
package enum TCPCatchAllScope: Sendable, Equatable {
	/// Destinations that are not one of the stack's addresses (an exit node).
	/// Needs ``NetstackConfiguration/forwarding``.
	case forwarded
	/// Any port of this local address without its own listener.
	case unlistened(IPAddress)
	/// This port of the addresses ``UserspaceStack/setAddresses(_:services:)``
	/// assigns to the named Tailscale Service.
	case service(String, port: UInt16)
}
