// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
import Synchronization

/// Why the stack behind a socket ended. The node marks the current lifetime
/// restarted before a runtime restart closes that stack, so its sockets report
/// ``NodeError/restarted`` instead of the terminal ``NodeError/stopped``.
package final class SocketLifetime: Sendable {
	/// Sockets of stacks that never restart, such as Tailcat's.
	package static let permanent = SocketLifetime()

	private let restarted = Atomic(false)

	package init() {}

	func markRestarted() {
		restarted.store(true, ordering: .releasing)
	}

	func error(_ error: NetstackError) -> NodeError {
		if error == .closed, restarted.load(ordering: .acquiring) { return .restarted }
		return .socket(error)
	}
}
