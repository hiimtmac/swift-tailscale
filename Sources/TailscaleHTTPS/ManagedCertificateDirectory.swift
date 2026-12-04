// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Logging
import NIOFileSystem

/// The built-in ``ManagedCertificateStorage``: owner-only files in one directory.
///
/// The directory's parent must exist; the first ``prepare()`` creates the
/// directory with mode `0700`, and files are created with mode `0600`. Every
/// operation refuses a directory or file that another user owns, that grants
/// group or other access, or whose final component is a symbolic link, without
/// repairing it. Each saved certificate is a new immutable file generation, so
/// a crash never pairs a new key with an old chain. The directory does not
/// coordinate between processes; give each running manager its own.
public struct ManagedCertificateDirectory: ManagedCertificateStorage {
	/// The directory path.
	public let path: String
	private let logger: Logger

	/// Failures to remove superseded certificate files are logged to `logger`,
	/// by default the calling task's `Logger.current`.
	///
	/// - Throws: ``ManagedHTTPSError/invalidConfiguration`` for an empty path.
	public init(
		path: String,
		logger: Logger = .current
	) throws(ManagedHTTPSError) {
		guard !path.isEmpty else { throw .invalidConfiguration }
		self.init(validatedPath: path, logger: logger)
	}

	init(
		validatedPath path: String,
		logger: Logger
	) {
		self.path = path
		self.logger = logger
	}

	public func prepare() async throws(ManagedHTTPSError) {
		try await withStorage { storage throws(ManagedHTTPSError) in try await storage.prepare() }
	}

	public func accountKey(directoryURL: String) async throws(ManagedHTTPSError) -> ManagedCertificateAccountKey? {
		try await withStorage { storage throws(ManagedHTTPSError) in
			try await storage.accountKey(directoryURL: directoryURL)
		}
	}

	public func saveAccountKey(
		_ key: ManagedCertificateAccountKey,
		directoryURL: String
	) async throws(ManagedHTTPSError) {
		try await withStorage { storage throws(ManagedHTTPSError) in
			try await storage.saveAccountKey(key, directoryURL: directoryURL)
		}
	}

	public func credentials(
		hostname: String,
		directoryURL: String
	) async throws(ManagedHTTPSError) -> ManagedCertificateCredentials? {
		try await withStorage { storage throws(ManagedHTTPSError) in
			try await storage.load(name: Self.credentialsName(hostname: hostname, directoryURL: directoryURL))
		}
	}

	public func saveCredentials(
		_ credentials: ManagedCertificateCredentials,
		hostname: String,
		directoryURL: String
	) async throws(ManagedHTTPSError) {
		try await withStorage { storage throws(ManagedHTTPSError) in
			try await storage.save(
				credentials,
				name: Self.credentialsName(hostname: hostname, directoryURL: directoryURL)
			)
		}
	}

	/// ACME accounts and replacement identifiers are scoped to one authority.
	/// This name keeps the file layout of releases before the storage protocol.
	private static func credentialsName(
		hostname: String,
		directoryURL: String
	) -> String {
		directoryURL + "\n" + hostname
	}

	/// A one-thread file system for each operation: managers touch storage a few
	/// times per renewal, and no thread outlives the call.
	private func withStorage<Result: Sendable>(
		_ body: @Sendable (CertificateStorage) async throws(ManagedHTTPSError) -> Result
	) async throws(ManagedHTTPSError) -> Result {
		do {
			return try await withFileSystem(numberOfThreads: 1) { @Sendable [path, logger] fileSystem in
				try await body(CertificateStorage(directory: FilePath(path), fileSystem: fileSystem, logger: logger))
			}
		} catch let error as ManagedHTTPSError {
			throw error
		} catch {
			throw Task.isCancelled ? .cancelled : .storage
		}
	}
}
