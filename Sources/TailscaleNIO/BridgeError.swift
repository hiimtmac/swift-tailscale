// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A framework exceeded the bridge's hard limit or requested unsupported I/O.
public enum BridgeError: Error, Equatable {
	case writeLimitExceeded
	case unsupportedOutboundType
}
