// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Transport

/// Package integration surface for a userspace IP stack's packet endpoint and control.
/// Socket capabilities are added with their implementations; the user-facing Tailscale API is reviewed separately.
package protocol NetStack: PacketTransport, ~Copyable {
	/// Replace interface addresses, including replacement with an empty list.
	/// Completion acknowledges application of the update, not just command enqueueing.
	/// This configures the local interface; it does not install dataplane routes.
	func setAddresses(_ addresses: [IPAddress]) async throws(Failure)

	/// Drive the stack within the caller's structured task tree. All protocol time and
	/// sleeps use this clock. Run once; implementations report repeated starts through
	/// Failure. Packet/control operations may execute while this method is suspended.
	/// Cancellation wakes pending operations and joins children before returning;
	/// implementation-specific shutdown details must retain the reference behavior.
	func run<C: Clock<Duration>>(clock: C) async throws(Failure)
}
