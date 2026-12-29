// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOFileSystem
import PlatformLibc

/// A file beside the key file, with the key file's ownership rules: owner-only,
/// and replaced atomically and durably. Callers serialize access to a path.
package enum PrivateFile {
	/// Returns nil when there is no file.
	package static func load(
		at path: String,
		maximumBytes: Int64
	) async throws(KeyFileError) -> [UInt8]? {
		do {
			return try await withFileSystem(numberOfThreads: 1) { fileSystem in
				do {
					return try await fileSystem.withFileHandle(forReadingAt: FilePath(path)) { handle in
						let info = try await handle.info()
						guard info.type == .regular else { throw KeyFileError.read }
						guard info.permissions.rawValue & 0o077 == 0, info.userID.rawValue == geteuid() else {
							throw KeyFileError.insecure
						}
						let contents = try await handle.readToEnd(maximumSizeAllowed: .bytes(maximumBytes))
						return Array(contents.readableBytesView)
					}
				} catch let error as FileSystemError where error.code == .notFound {
					return nil
				}
			}
		} catch {
			throw wrapping(error, otherwise: .read)
		}
	}

	package static func save(
		_ bytes: [UInt8],
		at path: String
	) async throws(KeyFileError) {
		do {
			try await withFileSystem(numberOfThreads: 1) { fileSystem in
				try await KeyFile.replace(FilePath(path), with: bytes, fileSystem: fileSystem)
			}
		} catch {
			throw wrapping(error, otherwise: .write)
		}
	}

	package static func remove(at path: String) async throws(KeyFileError) {
		do {
			try await withFileSystem(numberOfThreads: 1) { fileSystem in
				_ = try await fileSystem.removeItem(at: FilePath(path), recursively: false)
			}
		} catch {
			throw wrapping(error, otherwise: .write)
		}
	}

	private static func wrapping(
		_ error: any Error,
		otherwise fallback: KeyFileError
	) -> KeyFileError {
		if error is CancellationError { return .cancelled }
		return error as? KeyFileError ?? fallback
	}
}
