// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative

extension TailscaleNode {
	/// Logs this node out, as `tailscale logout` does, and starts a fresh login.
	///
	/// Control expires the node's key, so the device leaves the tailnet. The node
	/// then generates new node and network-lock keys (the machine key stays),
	/// discards its auth key, saves the identity like a key regeneration (to its
	/// key file and `onIdentityChange`), and restarts its network services, which
	/// closes open sockets. Queries wait for the next network map, and
	/// `authorization()` and `stateUpdates()` report the new login's outcome,
	/// normally `.interactiveRequired(url:)`. Call `shutdown()` afterwards to stop
	/// instead. Requires a connected control session: throws
	/// `controlUnavailable` while control is unreachable, and `stopped` unless the
	/// node is running.
	public func logout() async throws(NodeError) {
		guard phase == .running, let services else { throw .stopped }
		do {
			try await services.control.logout()
		} catch {
			throw Self.logoutError(error)
		}
		guard phase == .running, self.services === services else { throw .stopped }
		beginRestart()
		await services.restart(.loggedOut)
	}

	static func logoutError(_ error: RegistrationError) -> NodeError {
		switch error {
		case .cancelled: .cancelled
		case .timedOut: .timedOut
		case .rejected(let reason): .controlRejected(reason)
		case .machineNotAuthorized, .invalidResponse, .responseTooLarge, .invalidChallenge, .noise:
			.invalidControlResponse
		default: .controlUnavailable
		}
	}
}
