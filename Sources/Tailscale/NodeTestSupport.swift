// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
public import NIOSSL

extension TailscaleNode {
	/// Run a test-owned service in the normal node ownership scope.
	@_spi(TestSupport)
	public func runForTesting(
		service: @escaping @Sendable (TailscaleNode) async throws(NodeError) -> Void
	) async throws(NodeError) {
		try await run(service: service)
	}
	/// Preserve native direct/DERP tests with their fixture trust anchor.
	@_spi(TestSupport)
	public func runNativeForTesting<C: Clock<Duration>>(
		clock: C,
		trustRoots: NIOSSLTrustRoots
	) async throws(NodeError) {
		try await run { node throws(NodeError) in try await node.runNative(clock: clock, trustRoots: trustRoots) }
	}
}

extension TailscaleNode {
	/// Install the existing loopback proxy fixture's valid and invalid TLS names.
	@_spi(TestSupport)
	public func installProxyTestNamesForTesting() throws(NodeError) {
		guard let snapshot, var local = snapshot.node else { throw .invalidSocketState }
		local.name = "localhost"
		var peer = local
		peer.id = 2
		peer.name = "wrong.invalid"
		var peers = snapshot.peers
		peers[2] = peer
		magicDNS = MagicDNS(snapshot: NetmapSnapshot(node: local, peers: peers))
	}
}
