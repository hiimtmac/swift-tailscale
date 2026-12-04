// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An issued certificate chain and its private key, stored and replaced as one
/// unit.
public struct ManagedCertificateCredentials: Sendable {
	/// The leaf certificate's PKCS #8 `PRIVATE KEY` PEM document.
	public let privateKeyPEM: String
	/// The leaf certificate followed by its intermediates, as `CERTIFICATE` PEM documents.
	public let certificateChainPEM: String

	public init(
		privateKeyPEM: String,
		certificateChainPEM: String
	) {
		self.privateKeyPEM = privateKeyPEM
		self.certificateChainPEM = certificateChainPEM
	}

	/// The private key followed by the chain in one PEM text, the format of
	/// ``ManagedCertificateDirectory`` files. Storage that keeps one item per
	/// value, such as a Keychain item, can save this and restore it with
	/// ``init(pemRepresentation:)``.
	public var pemRepresentation: String {
		privateKeyPEM + "\n" + certificateChainPEM
	}

	/// Splits a ``pemRepresentation`` at its first `CERTIFICATE` document.
	///
	/// - Throws: ``ManagedHTTPSError/storage`` when the text has no certificate.
	public init(pemRepresentation: String) throws(ManagedHTTPSError) {
		let marker = "-----BEGIN CERTIFICATE-----"
		let parts = pemRepresentation.split(separator: marker, maxSplits: 1, omittingEmptySubsequences: false)
		guard parts.count == 2 else { throw .storage }
		self.init(privateKeyPEM: String(parts[0]), certificateChainPEM: marker + parts[1])
	}
}

extension ManagedCertificateCredentials: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
	public var description: String {
		"ManagedCertificateCredentials(<redacted>)"
	}

	public var debugDescription: String {
		description
	}

	public var customMirror: Mirror {
		Mirror(self, children: [])
	}
}
