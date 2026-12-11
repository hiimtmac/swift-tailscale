// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Control-plane presence, which does not establish reachability from this node.
public enum NodeStatus: Sendable, Equatable {
	case unknown
	case online
	/// Control's RFC3339 timestamp may be absent or privacy-rounded. observedAt
	/// is local Unix time when the offline report arrived; the clocks may differ.
	case offline(lastSeen: String?, observedAt: Duration)

	init(
		online: Bool?,
		lastSeen: String?,
		observedAt: Duration
	) {
		switch (online, lastSeen) {
		case (true, nil): self = .online
		case (false, _), (nil, .some): self = .offline(lastSeen: lastSeen, observedAt: observedAt)
		default: self = .unknown
		}
	}
}
