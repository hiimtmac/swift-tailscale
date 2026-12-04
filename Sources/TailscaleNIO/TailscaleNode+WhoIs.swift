// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
public import Tailscale

extension TailscaleNode {
	/// Identifies the tailnet peer at a NIO channel's remote address, such as
	/// Hummingbird's `context.remoteAddress` for a tailnet listener. Vapor's
	/// `request.remoteAddress` is Vapor's own address type; parse its `host` with
	/// `IPAddress(_:)` and use the `IPAddress` overload instead. Returns nil for an
	/// address that is not a tailnet IP.
	public func whoIs(_ address: SocketAddress) async throws(NodeError) -> PeerIdentity? {
		guard let text = address.ipAddress, let ip = try? IPAddress(text) else { return nil }
		return try await whoIs(ip)
	}
}
