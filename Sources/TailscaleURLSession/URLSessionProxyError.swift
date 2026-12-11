// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Configuration errors occur before any proxy credentials are installed.
public enum URLSessionProxyError: Error, Equatable, Sendable {
	case invalidMatchDomain
	case backgroundSessionUnsupported
	case platformUnsupported
}
