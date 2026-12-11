// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

/// Configuration for one authenticated loopback listener. Obtain it from a running
/// LocalProxy; keep that proxy alive until all clients using this value are closed.
/// Copying the endpoint neither starts work nor extends the listener's lifetime.
public struct ProxyEndpoint: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
	public let host: String
	public let port: Int
	public let protocolKind: ProxyProtocol
	@_spi(AdapterSupport) public let credentials: ProxyCredentials

	@_spi(AdapterSupport) public init?(
		proxy: LocalProxy,
		at address: SocketAddress
	) {
		guard let host = address.ipAddress, host == "127.0.0.1" || host == "::1",
			let port = address.port, port > 0, port <= 65_535
		else { return nil }
		self.host = host
		self.port = port
		self.protocolKind = proxy.protocolKind
		self.credentials = proxy.credentials
	}

	/// Credentials are deliberately omitted from ordinary diagnostic output.
	public var description: String { "\(protocolKind) proxy at \(host):\(port)" }
	public var debugDescription: String { description }
}
