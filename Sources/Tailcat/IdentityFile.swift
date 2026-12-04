// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ControlNative
import NIOCore
import NIOFileSystem

extension Identity {
	/// Go's identity files are at most a few kilobytes; refuse anything absurd.
	static let maximumFileSize = 1 << 20

	/// Loads an identity saved by ``write(toFile:overwrite:)`` or by the Go CLI
	/// (`tailcat genkey --key=...`, `$CONFIG/tailcat/keys/<name>.private.json`).
	/// Throws ``TailcatError/identityNotFound`` when no file exists at `path`.
	public init(contentsOfFile path: String) async throws(TailcatError) {
		let bytes: [UInt8]
		do {
			// A scoped file system, as for writes: `FileSystem.shared` starts NIO's
			// perpetual blocking pool, which LeakSanitizer reports at exit.
			bytes = try await withFileSystem(numberOfThreads: 1) { fileSystem in
				let buffer = try await ByteBuffer(
					contentsOf: FilePath(path),
					maximumSizeAllowed: .bytes(Int64(Self.maximumFileSize)),
					fileSystem: fileSystem
				)
				return Array(buffer.readableBytesView)
			}
		} catch let error as FileSystemError where error.code == .notFound {
			throw .identityNotFound
		} catch {
			throw .identityIO(String(describing: error))
		}
		try self.init(json: bytes)
	}

	/// Saves the identity owner-only (0600), creating parent directories
	/// owner-only (0700), as the Go CLI does. Without `overwrite` an existing
	/// file is an error, like `genkey` without `--force`; with it the file is
	/// replaced atomically through a synced temporary file, then the parent
	/// directory is synced. Callers must serialize access to the same path;
	/// the existence check and temporary file do not coordinate concurrent writers.
	public borrowing func write(
		toFile path: String,
		overwrite: Bool = false
	) async throws(TailcatError) {
		let bytes = json()
		let file = FilePath(path)
		do {
			try await withFileSystem(numberOfThreads: 1) { fileSystem in
				let parent = file.removingLastComponent()
				try await fileSystem.createDirectory(
					at: parent.isEmpty ? FilePath(".") : parent,
					withIntermediateDirectories: true,
					permissions: .init(rawValue: 0o700)
				)
				if !overwrite, try await fileSystem.info(forFileAt: file, infoAboutSymbolicLink: true) != nil {
					throw TailcatError.identityExists
				}
				let temporary = FilePath(path + ".tmp")
				_ = try await fileSystem.removeItem(at: temporary, recursively: false)
				try await fileSystem.withFileHandle(
					forWritingAt: temporary,
					options: .newFile(replaceExisting: false, permissions: .init(rawValue: 0o600))
				) { handle in
					_ = try await handle.write(contentsOf: bytes, toAbsoluteOffset: 0)
					try await handle.synchronize()
				}
				// One rename(2), so a crash keeps either the old or the new identity
				// and the server's address with it.
				try AtomicRename.replace(file, with: temporary)
				try await fileSystem.withDirectoryHandle(atPath: parent.isEmpty ? FilePath(".") : parent) { directory in
					try await directory.fileHandle.synchronize()
				}
			}
		} catch let error as TailcatError {
			throw error
		} catch {
			throw .identityIO(String(describing: error))
		}
	}
}
