// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Peer-specific convenience capability. Concurrent requests use independent
/// TCP/TLS streams within the owning node's configured connection budget.
@MainActor
public final class BrowserConnection {
	private let node: BrowserNode
	private let hostname: String
	public var nodeID: Int64 { node.nodeID }

	init(
		node: BrowserNode,
		hostname: String
	) { self.node = node; self.hostname = hostname }

	public func request(
		method: BrowserHTTPMethod = .get,
		path: String,
		headers: [BrowserHTTPHeader] = [],
		body: [UInt8] = []
	) async throws(BrowserClientError) -> BrowserHTTPResponse {
		try await node.request(to: hostname, method: method, path: path, headers: headers, body: body)
	}

	/// Closes the owning node and with it every connection to every peer, not
	/// only this one; leaving the node's scope does the same.
	public func closeNode() { node.close() }
}
