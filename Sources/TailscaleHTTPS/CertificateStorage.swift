// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import Logging
import NIOCore
import NIOFileSystem
import PlatformFoundation
import PlatformLibc

/// The file operations behind ``ManagedCertificateDirectory``. One running
/// manager owns this directory. Immutable, transactionally created generations
/// keep a crash from pairing a new key with an old certificate.
/// NIOFileSystem.replaceItem currently unlinks before moving; it is not used.
struct CertificateStorage: Sendable {
	let directory: FilePath
	let fileSystem: FileSystem
	let logger: Logger

	func prepare() async throws(ManagedHTTPSError) {
		do {
			try await fileSystem.createDirectory(
				at: directory,
				withIntermediateDirectories: false,
				permissions: .init(rawValue: 0o700)
			)
			guard let info = try await fileSystem.info(forFileAt: directory, infoAboutSymbolicLink: true),
				// 0o077: any group or other permission bit.
				info.type == .directory, info.permissions.rawValue & 0o077 == 0, info.userID.rawValue == geteuid()
			else { throw ManagedHTTPSError.insecureStorage }
		} catch let error as ManagedHTTPSError {
			throw error
		} catch {
			throw Task.isCancelled ? .cancelled : .storage
		}
	}

	func accountKey(directoryURL: String) async throws(ManagedHTTPSError) -> ManagedCertificateAccountKey? {
		try await read(Self.accountName(directoryURL)).map(ManagedCertificateAccountKey.init(pemRepresentation:))
	}

	func saveAccountKey(
		_ key: ManagedCertificateAccountKey,
		directoryURL: String
	) async throws(ManagedHTTPSError) {
		try await write(key.pemRepresentation, named: Self.accountName(directoryURL))
	}

	func load(name: String) async throws(ManagedHTTPSError) -> ManagedCertificateCredentials? {
		guard let latest = try await generations(name: name).max() else { return nil }
		guard let contents = try await read(Self.prefix(name) + String(latest) + ".pem") else { throw .storage }
		return try ManagedCertificateCredentials(pemRepresentation: contents)
	}

	func save(
		_ credentials: ManagedCertificateCredentials,
		name: String
	) async throws(ManagedHTTPSError) {
		let generations = try await generations(name: name)
		let previous = generations.max() ?? 0
		guard previous < UInt64.max else { throw .storage }
		try await write(credentials.pemRepresentation, named: Self.prefix(name) + String(previous + 1) + ".pem")
		// Publishing the new immutable generation is the commit. Cleanup failures
		// retain the new state and are reported separately, including cancellation.
		for generation in generations {
			do {
				try await fileSystem.removeItem(
					at: directory.appending(Self.prefix(name) + String(generation) + ".pem")
				)
			} catch {
				logger.info("Old certificate generation cleanup failed")
			}
		}
	}

	private func generations(name: String) async throws(ManagedHTTPSError) -> [UInt64] {
		do {
			return try await fileSystem.withDirectoryHandle(
				atPath: directory,
				options: .init(followSymbolicLinks: false)
			) { handle in
				var generations: [UInt64] = []
				for try await entry in handle.listContents() {
					let filename = entry.name.description
					let prefix = Self.prefix(name)
					guard filename.hasPrefix(prefix), filename.hasSuffix(".pem") else { continue }
					guard let generation = UInt64(filename.dropFirst(prefix.count).dropLast(4)), generations.count < 32
					else {
						throw ManagedHTTPSError.storage
					}
					generations.append(generation)
				}
				return generations
			}
		} catch let error as ManagedHTTPSError {
			throw error
		} catch {
			throw Task.isCancelled ? .cancelled : .storage
		}
	}

	private func read(_ name: String) async throws(ManagedHTTPSError) -> String? {
		do {
			return try await fileSystem.withDirectoryHandle(
				atPath: directory,
				options: .init(followSymbolicLinks: false)
			) { directory in
				try await directory.withFileHandle(
					forReadingAt: FilePath(name),
					options: .init(followSymbolicLinks: false)
				) { file in
					let info = try await file.info()
					guard info.type == .regular, info.permissions.rawValue & 0o077 == 0,
						info.userID.rawValue == geteuid()
					else { throw ManagedHTTPSError.insecureStorage }
					let bytes = try await file.readToEnd(maximumSizeAllowed: .bytes(1024 * 1024))
					return String(decoding: bytes.readableBytesView, as: UTF8.self)
				}
			}
		} catch let error as FileSystemError where error.code == .notFound {
			return nil
		} catch let error as ManagedHTTPSError {
			throw error
		} catch {
			throw Task.isCancelled ? .cancelled : .storage
		}
	}

	private func write(
		_ contents: String,
		named name: String
	) async throws(ManagedHTTPSError) {
		do {
			try Task.checkCancellation()
			try await fileSystem.withDirectoryHandle(atPath: directory, options: .init(followSymbolicLinks: false)) {
				directory in
				try await directory.withFileHandle(
					forWritingAt: FilePath(name),
					options: .init(
						existingFile: .none,
						newFile: .init(permissions: .init(rawValue: 0o600)),
						followSymbolicLinks: false,
						closeOnExec: true
					)
				) { file in
					try await file.write(contentsOf: Array(contents.utf8), toAbsoluteOffset: 0)
					try await file.synchronize()
					try Task.checkCancellation()
				}
				try await directory.synchronize()
			}
		} catch {
			throw Task.isCancelled ? .cancelled : .storage
		}
	}

	private static func accountName(_ directoryURL: String) -> String {
		"account-" + hash(directoryURL) + ".pem"
	}

	private static func prefix(_ name: String) -> String {
		"certificate-" + hash(name) + "-"
	}

	private static func hash(_ text: String) -> String {
		ACMECoding.base64(SHA256.hash(data: Array(text.utf8)))
	}
}
