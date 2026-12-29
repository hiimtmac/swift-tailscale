// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The latest lifecycle, authorization and background network outcome.
public struct NodeState: Sendable, Equatable {
	public enum Phase: Sendable {
		case idle, running, stopping, stopped
	}

	public internal(set) var phase: Phase = .idle
	public internal(set) var authorization: Authorization?
	public internal(set) var lastNetworkIssue: NodeError?
	public internal(set) var failure: NodeError?
	/// Tailnet Lock as this node applies it, or nil when the tailnet does not use it.
	public internal(set) var tailnetLock: TailnetLockStatus?
	/// Runtime restarts since ``TailscaleNode/run()`` started: a node-key
	/// regeneration or ``TailscaleNode/logout()``. Each restart closes the
	/// sockets opened before it with ``NodeError/restarted``; open them again.
	/// The phase stays ``Phase/running``.
	public internal(set) var restartCount = 0
}
