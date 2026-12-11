// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Persistent state for one ``ManagedCertificate``: an ACME account key for each
/// certificate authority and the latest issued certificate with its private key.
///
/// ``ManagedCertificateDirectory`` is the built-in owner-only file storage, and
/// the `storageDirectory:` initializers use it. Conform your own type to keep
/// the same state elsewhere, such as the Keychain; certificate issuance and
/// renewal are unchanged.
///
/// - Concurrency: a manager calls one requirement at a time, in order:
///   ``prepare()``, the account key, then the stored credentials, and
///   ``saveCredentials(_:hostname:directoryURL:)`` after each issuance. Give
///   each running manager its own storage, or its own namespace in shared storage.
/// - Atomicity: ``saveCredentials(_:hostname:directoryURL:)`` must replace the
///   chain and private key as one unit. After a crash or cancellation,
///   ``credentials(hostname:directoryURL:)`` returns either the previous or the
///   new credentials, never a mixture.
/// - Errors: throw ``ManagedHTTPSError/storage`` for failed reads or writes,
///   ``ManagedHTTPSError/insecureStorage`` when stored state is not protected
///   as required, and ``ManagedHTTPSError/cancelled`` for cancellation. A
///   failure during startup ends ``ManagedCertificate/run()``; a failed save
///   after a renewal keeps the current certificate and retries saving the
///   already-issued one.
/// - Secrets: both values contain private keys. Store them with owner-only
///   protection and do not log them; their descriptions are redacted.
public protocol ManagedCertificateStorage: Sendable {
	/// Prepares and checks the storage once each time ``ManagedCertificate/run()``
	/// starts. The default does nothing.
	func prepare() async throws(ManagedHTTPSError)

	/// The account key saved for the ACME directory at `directoryURL`, or nil if
	/// none is saved. The manager generates and saves one when this is nil.
	func accountKey(directoryURL: String) async throws(ManagedHTTPSError) -> ManagedCertificateAccountKey?

	/// Saves a newly generated account key, before the manager registers it with
	/// the authority at `directoryURL`.
	func saveAccountKey(
		_ key: ManagedCertificateAccountKey,
		directoryURL: String
	) async throws(ManagedHTTPSError)

	/// The latest credentials saved for `hostname` from the authority at
	/// `directoryURL`, or nil if none are saved. The manager validates them and
	/// replaces credentials that are expired, mismatched or no longer trusted.
	func credentials(
		hostname: String,
		directoryURL: String
	) async throws(ManagedHTTPSError) -> ManagedCertificateCredentials?

	/// Atomically replaces the credentials for `hostname` from the authority at
	/// `directoryURL` with newly issued, validated ones.
	func saveCredentials(
		_ credentials: ManagedCertificateCredentials,
		hostname: String,
		directoryURL: String
	) async throws(ManagedHTTPSError)
}

extension ManagedCertificateStorage {
	public func prepare() async throws(ManagedHTTPSError) {}
}
