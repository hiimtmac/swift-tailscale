// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
import ControlNative

extension TailscaleNode {
	/// The names control lets this node get HTTPS certificates for, as Go's
	/// `tsnet.Server.CertDomains` reports: normally this node's MagicDNS name,
	/// `<host>.<tailnet>.ts.net`. Empty when the tailnet has not enabled HTTPS
	/// certificates. Waits for the first network map.
	public func certificateDomains() async throws(NodeError) -> [String] {
		try await waitForMap()
		return certificateDNS?.certDomains ?? []
	}

	/// The HTTPS product consumes this boundary without exposing control models.
	package func certificateDomain(_ requested: String) async throws(CertificateControlError) -> String {
		do {
			try await waitForMap()
		} catch {
			// Waiting fails only for cancellation or a stopped or failed node.
			if Task.isCancelled || error == .cancelled { throw .cancelled }
			throw .stopped
		}
		return try CertificateDomain.resolve(requested, configuration: certificateDNS)
	}

	package func setCertificateDNS(
		name: String,
		value: String
	) async throws(CertificateControlError) {
		// Recheck after ACME awaits: a fresh control map can revoke eligibility.
		let name = try await certificateDomain(name)
		guard let control = services?.control else { throw .unavailable }
		try await control.setCertificateDNS(name: name, value: value)
	}
}
