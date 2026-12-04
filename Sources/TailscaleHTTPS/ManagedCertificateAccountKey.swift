// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An ACME account's P-256 private key, as a PEM document. Persist it with the
/// same protection as a TLS private key.
public struct ManagedCertificateAccountKey: Sendable {
	/// The PKCS #8 `PRIVATE KEY` PEM document.
	public let pemRepresentation: String

	/// Wraps a PEM document previously read from ``pemRepresentation``. The
	/// manager rejects a key that does not parse with ``ManagedHTTPSError/storage``.
	public init(pemRepresentation: String) {
		self.pemRepresentation = pemRepresentation
	}
}

extension ManagedCertificateAccountKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
	public var description: String {
		"ManagedCertificateAccountKey(<redacted>)"
	}

	public var debugDescription: String {
		description
	}

	public var customMirror: Mirror {
		Mirror(self, children: [])
	}
}
