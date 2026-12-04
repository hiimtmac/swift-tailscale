// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The part of a node responsible for a background failure.
public enum NodeComponent: Sendable, Equatable {
	case control, stack, direct, relay, networkCheck, networkMonitor, discovery, peers, forwarding
}
