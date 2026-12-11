// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failures of ``LocalProxy/run(node:on:ipv6:port:logger:onListening:)`` and
/// ``LocalProxy/endpoint``. One client connection's failure ends only that
/// connection and is logged at `debug`; it is never thrown here.
public enum ProxyError: Error, Sendable {
	case alreadyStarted
	case stopped
	/// The proxy could not bind its loopback listener.
	case rejected
	case transport(any Error)
}

/// Why one proxied client connection ended, for adapters that drive
/// connections themselves.
@_spi(AdapterSupport) public enum ProxyConnectionError: Error, Sendable {
	/// The client's request was not a supported, permitted proxy request.
	case rejected
	case truncatedHandshake
	case timedOut
	case concurrentRead
	case transport(any Error)
}
