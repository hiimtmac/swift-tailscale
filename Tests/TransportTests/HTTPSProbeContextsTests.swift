// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOSSL
import Testing
@testable import TransportNative

@Suite("HTTPS probe TLS context reuse")
struct HTTPSProbeContextsTests {
	@Test("One context per hostname-verification mode is built and reused")
	func reuse() throws {
		let contexts = HTTPSProbeContexts(
			trustRoots: .certificates([try NIOSSLCertificate(bytes: Array(LatencyTLSFixtures.ca.utf8), format: .pem)])
		)
		let named = try contexts.context(verifyingHostname: true)
		let address = try contexts.context(verifyingHostname: false)
		#expect(try contexts.context(verifyingHostname: true) === named)
		#expect(try contexts.context(verifyingHostname: false) === address)
		#expect(named !== address)
	}
}
