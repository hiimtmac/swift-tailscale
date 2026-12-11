// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
import JSONSupport
package import Keys
import NIOCore
import NIOFileSystem

import Serialization
import SerializationJSON
import PlatformLibc

/// Native asynchronous persistence. This is the explicit private-key export boundary.
/// Writes replace the file durably and atomically (see `replace`); callers must
/// still serialize access to a path.
/// File format and failure policy: <doc:IdentityAndConfiguration#The-key-file>.
package enum KeyFile {
	/// Largest key file read; a valid one is a few hundred bytes.
	static var maximumSize: Int64 { 64 * 1024 }

	package static func load(
		at path: String,
		badFormat: BadFormatBehavior = .error
	) async throws(KeyFileError) -> PersistState {
		guard !Task.isCancelled else { throw .cancelled }
		// NIO's scoped helper returns Copyable results. Fill one local noncopyable
		// optional instead, then transfer its owner after the worker pool shuts down.
		var state: PersistState?
		do {
			try await withFileSystem(numberOfThreads: 1) { fileSystem in
				state = try await load(at: path, badFormat: badFormat, fileSystem: fileSystem)
			}
		} catch let error as KeyFileError {
			throw error
		} catch is CancellationError {
			throw .cancelled
		} catch {
			throw .read
		}
		guard let state = consume state else { throw .read }
		return state
	}

	private static func load(
		at path: String,
		badFormat: BadFormatBehavior,
		fileSystem: FileSystem
	) async throws(KeyFileError) -> PersistState {
		let file = FilePath(path)
		let parent = file.removingLastComponent()
		do {
			try await fileSystem.createDirectory(
				at: parent.isEmpty ? FilePath(".") : parent,
				withIntermediateDirectories: true,
				// Owner-only, as Go creates its state directory. Existing directories keep theirs.
				permissions: .init(rawValue: 0o700)
			)
		} catch is CancellationError {
			throw .cancelled
		} catch {
			throw .write
		}

		let contents: ByteBuffer?
		let insecure: Bool
		do {
			// The handle's own status (fstat), as certificate storage checks it:
			// a key file another user could read, or replace, is refused rather
			// than used. A few hundred bytes are expected.
			(contents, insecure) = try await fileSystem.withFileHandle(forReadingAt: file) { handle in
				let info = try await handle.info()
				// A directory or device is unreadable as a key file, never replaced.
				guard info.type == .regular else { throw KeyFileError.read }
				let secure = info.permissions.rawValue & 0o077 == 0 && info.userID.rawValue == geteuid()
				// Without permission to replace it, an insecure file is refused unread.
				guard secure || badFormat == .overwrite else { throw KeyFileError.insecure }
				return try await (handle.readToEnd(maximumSizeAllowed: .bytes(Self.maximumSize)), !secure)
			}
		} catch let error as FileSystemError where error.code == .notFound {
			(contents, insecure) = (nil, false)
		} catch let error as KeyFileError {
			throw error
		} catch is CancellationError {
			throw .cancelled
		} catch {
			throw .read
		}

		if let contents {
			var validButInsecure = false
			do {
				let state = try decode(contents.readableBytesUInt8Span)
				guard insecure else { return state }
				validButInsecure = true
			} catch {
				guard badFormat == .overwrite else { throw error }
			}
			// `.overwrite` replaces unusable keys, never valid ones: an insecure
			// file holding an identity is refused, so fixing its mode keeps the
			// device instead of registering a new one.
			if validButInsecure { throw .insecure }
		}
		guard !Task.isCancelled else { throw .cancelled }
		let state = PersistState()
		do {
			try await replace(file, with: encode(state), fileSystem: fileSystem)
		} catch let error as KeyFileError {
			throw error
		} catch is CancellationError {
			throw .cancelled
		} catch {
			throw .write
		}
		return state
	}

	/// Writes a sibling temporary file, syncs it, moves it over `file` and syncs the
	/// directory, so the keys are never truncated in place. The new file is
	/// owner-only even when it replaces a more permissive one. Rust's
	/// tokio::fs::write truncates in place under the umask; a deliberate divergence.
	/// A symbolic link keeps pointing at its target: the final target is replaced.
	/// As in Go's atomicfile, one `rename(2)` replaces the file, so a crash leaves
	/// either the old or the new keys.
	private static func replace(
		_ link: FilePath,
		with bytes: [UInt8],
		fileSystem: FileSystem
	) async throws {
		let file = try await resolveLinks(link, fileSystem: fileSystem)
		let temporary = FilePath(file.string + ".tmp")
		// A leftover from an interrupted write would keep its own permissions.
		_ = try await fileSystem.removeItem(at: temporary, recursively: false)
		try await fileSystem.withFileHandle(
			forWritingAt: temporary,
			options: .newFile(replaceExisting: false, permissions: .init(rawValue: 0o600))
		) { handle in
			_ = try await handle.write(contentsOf: bytes, toAbsoluteOffset: 0)
			try await handle.synchronize()
		}
		try AtomicRename.replace(file, with: temporary)
		let parent = file.removingLastComponent()
		try await fileSystem.withDirectoryHandle(atPath: parent.isEmpty ? FilePath(".") : parent) { directory in
			try await directory.fileHandle.synchronize()
		}
	}

	private static func resolveLinks(
		_ path: FilePath,
		fileSystem: FileSystem
	) async throws -> FilePath {
		var path = path
		// The kernel's own bound (ELOOP) for chains of symbolic links.
		for _ in 0..<40 {
			guard let info = try await fileSystem.info(forFileAt: path, infoAboutSymbolicLink: true),
				info.type == .symlink
			else { return path }
			let destination = try await fileSystem.destinationOfSymbolicLink(at: path)
			path = destination.isAbsolute ? destination : path.removingLastComponent().pushing(destination)
		}
		throw KeyFileError.write
	}

	/// Replaces the file at `path` with `state` durably and atomically; see `replace`.
	package static func save(
		_ state: borrowing PersistState,
		at path: String
	) async throws(KeyFileError) {
		guard !Task.isCancelled else { throw .cancelled }
		let bytes = try encode(state)
		do {
			try await withFileSystem(numberOfThreads: 1) { fileSystem in
				try await replace(FilePath(path), with: bytes, fileSystem: fileSystem)
			}
		} catch let error as KeyFileError {
			throw error
		} catch is CancellationError {
			throw .cancelled
		} catch {
			throw .write
		}
	}

	package static func decode(_ bytes: Span<UInt8>) throws(KeyFileError) -> PersistState {
		do {
			try GoJSONSyntax.validatePunctuation(bytes)
			let file = try JSONDeserializer().deserialize(KeyFileJSON.self, from: bytes.bytes)
			return try PersistState(
				machineKey: Export<MachineKeyPair>(text: file.keyState.machineKey),
				networkLockKey: Export<NetworkLockKeyPair>(text: file.keyState.networkLockKey),
				nodeKey: Export<NodeKeyPair>(text: file.keyState.nodeKey)
			)
		} catch {
			throw .read
		}
	}

	package static func encode(_ state: borrowing PersistState) throws(KeyFileError) -> [UInt8] {
		// Only the short-lived text adapter crosses the JSON boundary. Runtime keys,
		// Export and PersistState retain their noncopyable ownership and redaction.
		let file = KeyFileJSON(
			keyState: .init(
				machineKey: state.machineKey.text,
				networkLockKey: state.networkLockKey.text,
				nodeKey: state.nodeKey.text
			)
		)
		do {
			let bytes: GrowableSerializationBytes = try JSONSerializer().serialize(file)
			let span = bytes.span
			// Copy once into exactly sized storage through OutputSpan.
			return Array(capacity: span.count) { output in
				for index in span.indices { output.append(span[index]) }
			}
		} catch {
			throw .write
		}
	}
}

// Keep key-file policy separate from Go's permissive control models. The Rust
// serde layout requires exact field names, all three keys, no repeated known
// fields, and unescaped private-key values. Unknown values remain syntax checked.
private struct KeyFileJSON: JSONDeserializable, JSONSerializable {
	let keyState: State

	static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var known = false
			var state: State?
			try object.deserializeEachField { key throws(DeserializationError) in
				known = key.matches(JSONFieldName("key_state"))
			} andValue: { (value: consuming _) throws(DeserializationError) in
				if known {
					guard state == nil else { throw .dataCorrupted() }
					state = try value.deserialize(State.self)
				} else {
					_ = try value.deserialize(JSONIgnoredValue.self)
				}
			}
			guard let state else { throw DeserializationError(.dataCorrupted) }
			return Self(keyState: state)
		}
	}

	func serialize(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
	) throws(SerializationError) {
		try encoder.serializeDictionary { object throws(SerializationError) in
			try object.serialize(key: "key_state", value: keyState)
		}
	}

	struct State: JSONDeserializable, JSONSerializable {
		let machineKey: String
		let networkLockKey: String
		let nodeKey: String

		static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
			from decoder: consuming D
		) throws(DeserializationError) -> Self {
			try decoder.deserializeStruct { object throws(DeserializationError) in
				var machine = ""
				var networkLock = ""
				var node = ""
				var field = 0
				var seen = 0
				try object.deserializeEachField { key throws(DeserializationError) in
					field =
						key.matches(JSONFieldName("machine_key"))
						? 1
						: key.matches(JSONFieldName("network_lock_key"))
							? 2 : key.matches(JSONFieldName("node_key")) ? 4 : 0
				} andValue: { (value: consuming _) throws(DeserializationError) in
					guard field != 0 else {
						_ = try value.deserialize(JSONIgnoredValue.self)
						return
					}
					guard seen & field == 0 else { throw .dataCorrupted() }
					seen |= field
					let text = try value.deserializeString(KeyFileStringVisitor())
					switch field {
					case 1: machine = text
					case 2: networkLock = text
					default: node = text
					}
				}
				// Field bits 1, 2 and 4: all three keys present.
				guard seen == 7 else { throw DeserializationError(.dataCorrupted) }
				return Self(machineKey: machine, networkLockKey: networkLock, nodeKey: node)
			}
		}

		func serialize(
			to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
		) throws(SerializationError) {
			try encoder.serializeDictionary { object throws(SerializationError) in
				try object.serialize(key: "machine_key", value: machineKey)
				try object.serialize(key: "network_lock_key", value: networkLockKey)
				try object.serialize(key: "node_key", value: nodeKey)
			}
		}
	}
}

private struct KeyFileStringVisitor: DeserializationStringVisitor {
	typealias DeserializedValue = String

	func visitUTF8Bytes(_ bytes: UTF8Span) throws(DeserializationError) -> String {
		String(copying: bytes)
	}

	func visitUTF8Bytes(
		_ pieces: inout some (DeserializationUTF8Iterator & ~Copyable & ~Escapable)
	) throws(DeserializationError) -> String {
		// The parser delivers a string in pieces only when it contains escapes.
		// serde's borrowed private-key deserializer rejects those strings as well.
		throw .dataCorrupted()
	}
}
