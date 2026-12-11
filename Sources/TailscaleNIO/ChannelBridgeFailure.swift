// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Identifies which owner failed while retaining the original framework error.
public enum ChannelBridgeFailure: Error {
	case configuration(any Error)
	case application(any Error)
	case transport(any Error)
	case cancelled
}
