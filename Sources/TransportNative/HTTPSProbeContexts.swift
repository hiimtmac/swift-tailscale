// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOSSL
import Synchronization

/// The TLS contexts a latency prober reuses across servers and rounds. A
/// context depends only on the trust roots and on whether the hostname is
/// verified (an IP certificate identity is checked after the handshake), and
/// building one loads the trust roots: about 2.7 ms with the system roots
/// (Linux arm64, release), once per measured region in every round otherwise.
/// Go's crypto/x509 likewise loads the system pool once per process.
/// Server names, pins and handlers stay per connection.
package final class HTTPSProbeContexts: Sendable {
	private let trustRoots: NIOSSLTrustRoots
	private let contexts = Mutex<[Bool: NIOSSLContext]>([:])

	package init(trustRoots: NIOSSLTrustRoots = .default) {
		self.trustRoots = trustRoots
	}

	/// Built outside the lock, so concurrent first uses may each build one;
	/// the first stored is kept.
	func context(verifyingHostname: Bool) throws -> NIOSSLContext {
		if let context = contexts.withLock({ $0[verifyingHostname] }) { return context }
		let context = try NIOSSLContext(
			configuration: HTTPSProbe.tlsConfiguration(trustRoots: trustRoots, verifyingHostname: verifyingHostname)
		)
		return contexts.withLock { stored in
			if let existing = stored[verifyingHostname] { return existing }
			stored[verifyingHostname] = context
			return context
		}
	}
}
