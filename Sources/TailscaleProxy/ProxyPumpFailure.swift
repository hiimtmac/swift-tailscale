// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Distinguishes a failed destination from a failed source, as in Go socks5's
/// dstError. A write failure does not imply that the opposite reader is drained.
@_spi(AdapterSupport) public enum ProxyPumpFailure: Error {
	case destination(any Error)
}
