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
	/// normally `.interactiveRequired(url:)`. When this returns, the old login is
	/// forgotten and the new identity is saved; call `shutdown()` afterwards to
	/// stop instead of logging in again. Requires a connected control session: throws
	/// `controlUnavailable` while control is unreachable, and `stopped` unless the
	/// node is running. Throws `identityWrite`, and stops the node, when control
	/// accepted the logout but the new identity could not be saved.
	public func logout() async throws(NodeError) {
		guard phase == .running, let services else { throw .stopped }
		// The run scope waits for this call, so a concurrent shutdown cannot end
		// the node between control's answer and the saved identity.
		logouts.calls += 1
		defer {
			logouts.calls -= 1
			wakeLogoutWaiters()
		}
		do {
			try await services.control.logout()
		} catch {
			throw Self.logoutError(error)
		}
		guard self.services === services else { throw .stopped }
		while case .saving = logouts.outcome { await waitForLogoutChange() }
		switch logouts.outcome {
		case .saved: return
		case .failed(let error): throw error
		case .saving, nil: break
		}
		logouts.outcome = .saving
		authKey = nil
		if phase == .running, !restarting { beginRestart() }
		forgetLogin()
		await services.restart(.loggedOut)
		do throws(NodeError) {
			// The old key is gone, so the new one is saved even for a cancelled caller.
			#if APPLE_26_SUBSTITUTES
				// The shield needs the Apple 27 runtime; even behind `#available` its
				// symbols keep the binary from loading on 26. The run scope saves
				// what a cancelled caller could not.
				try await replaceLogin()
			#else
				try await withTaskCancellationShield { () async throws(NodeError) in try await replaceLogin() }
			#endif
			logouts.outcome = .saved
		} catch {
			logouts.outcome = .failed(error)
			wakeLogoutWaiters()
			throw error
		}
		wakeLogoutWaiters()
	}

	/// Go clears the whole persisted login; the machine key stays.
	func replaceLogin() async throws(NodeError) {
		let replacement = try copyIdentity().loginReplacement()
		try await persist(replacement)
		identity = consume replacement
	}

	/// Returns once no `logout()` call is in progress. Each one ends: its request
	/// fails when the runtime's control session closes.
	func finishLogoutCalls() async {
		while logouts.calls > 0 { await waitForLogoutChange() }
	}

	/// Joins regardless of cancellation, as `shutdown()` does.
	private func waitForLogoutChange() async {
		await withCheckedContinuation { logouts.waiters.append($0) }
	}

	private func wakeLogoutWaiters() {
		for waiter in exchange(&logouts.waiters, with: []) { waiter.resume() }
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

/// `logout()` calls in progress and what became of the login they ended.
struct LogoutProgress {
	enum Outcome {
		/// Control accepted a logout; the new identity is being saved.
		case saving
		case saved
		case failed(NodeError)
	}

	var calls = 0
	/// Taken by the run scope once the logged-out runtime has ended.
	var outcome: Outcome?
	var waiters: [CheckedContinuation<Void, Never>] = []
}
