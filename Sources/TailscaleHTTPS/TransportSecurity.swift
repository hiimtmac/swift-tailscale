// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// TLS for a tailnet server adapter. WireGuard already encrypts tailnet traffic;
/// TLS adds an `https` endpoint whose certificate names the server. Every server
/// adapter accepts the same three choices; `Custom` is that framework's own TLS
/// configuration type.
public enum TransportSecurity<Custom: Sendable>: Sendable {
	case plaintext

	/// The node's managed certificate. Each handshake presents the current
	/// certificate, so renewal needs no restart. Servers wait for the first
	/// certificate before they start listening.
	case managed(ManagedCertificate)

	/// TLS or mutual TLS with credentials the application supplies.
	case custom(Custom)
}

extension TransportSecurity {
	/// The managed certificate, if this configuration uses one.
	public var managedCertificate: ManagedCertificate? {
		if case .managed(let certificate) = self { certificate } else { nil }
	}
}
