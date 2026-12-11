// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import Keys
import NIOCore
import NIOFileSystem
// Behavioral cases derived from tailscale-rs/src/config.rs and ts_keys/src/keystate.rs
// at b44db0da; neither file has upstream unit tests.
import PlatformFoundation
import Testing

@testable import Control

@Suite("tailscale::config::load_key_file behavioral coverage")
struct KeyFileTests {
	@Test("Creates missing parents and identity; reload preserves bytes and rotates discovery")
	func createAndReload() async throws {
		try await withDirectory { directory, fileSystem in
			let path = directory.appending("nested/keys.json")
			let first = try await KeyFile.load(at: path.string)
			let bytes = try await read(path, fileSystem: fileSystem)
			let second = try await KeyFile.load(at: path.string, badFormat: .overwrite)
			#expect(try await read(path, fileSystem: fileSystem) == bytes)
			let a = NodeState(persisted: first)
			let b = NodeState(persisted: second)
			#expect(a.machineKeys.publicKey == b.machineKeys.publicKey)
			#expect(a.nodeKeys.publicKey == b.nodeKeys.publicKey)
			#expect(a.networkLockKeys.publicKey == b.networkLockKeys.publicKey)
			#expect(a.discoKeys.publicKey != b.discoKeys.publicKey)
			let config = try await NodeConfiguration(keyFile: path.string)
			#expect(config.keyState.nodeKey.importKey().publicKey == a.nodeKeys.publicKey)
			#expect(config.registration.hostname == nil)
			#expect(!config.registration.ephemeral)
		}
	}

	@Test("Malformed contents are preserved unless overwrite is explicitly selected")
	func badFormat() async throws {
		try await withDirectory { directory, fileSystem in
			let path = directory.appending("keys.json")
			let original = ByteBuffer(string: "not-json-synthetic-secret")
			try await original.write(
				toFileAt: path,
				options: .newFile(replaceExisting: false, permissions: .ownerReadWrite),
				fileSystem: fileSystem
			)
			do {
				let unexpected = try await KeyFile.load(at: path.string)
				_ = consume unexpected
				Issue.record("Malformed key file unexpectedly loaded")
			} catch {
				#expect((error as? KeyFileError) == .read)
				#expect(String(describing: error) == "read")
			}
			#expect(try await read(path, fileSystem: fileSystem) == original)
			let replaced = try await KeyFile.load(at: path.string, badFormat: .overwrite)
			let loaded = try await KeyFile.load(at: path.string)
			#expect(replaced.nodeKey.importKey().publicKey == loaded.nodeKey.importKey().publicKey)
			#expect(try await read(path, fileSystem: fileSystem) != original)
		}
	}

	@Test("Read errors never trigger overwrite; parent and final write errors stay distinct")
	func ioErrors() async throws {
		try await withDirectory { directory, fileSystem in
			do {
				let unexpected = try await KeyFile.load(at: directory.string, badFormat: .overwrite)
				_ = consume unexpected
				Issue.record("Directory unexpectedly read as a key file")
			} catch {
				#expect((error as? KeyFileError) == .read)
			}
			let file = directory.appending("ordinary-file")
			try await ByteBuffer(string: "unchanged").write(toFileAt: file, fileSystem: fileSystem)
			do {
				let unexpected = try await KeyFile.load(at: file.appending("child").string)
				_ = consume unexpected
				Issue.record("Parent file unexpectedly accepted as a directory")
			} catch {
				#expect((error as? KeyFileError) == .write)
			}
			let link = directory.appending("dangling-link")
			try await fileSystem.createSymbolicLink(
				at: link,
				withDestination: directory.appending("missing-parent/keys.json")
			)
			do {
				let unexpected = try await KeyFile.load(at: link.string)
				_ = consume unexpected
				Issue.record("Write through dangling link unexpectedly succeeded")
			} catch {
				#expect((error as? KeyFileError) == .write)
			}
			#expect(try await read(file, fileSystem: fileSystem) == ByteBuffer(string: "unchanged"))
		}
	}

	@Test("Explicit overwrite replaces the existing symlink target without replacing the link")
	func overwriteSymlink() async throws {
		try await withDirectory { directory, fileSystem in
			let target = directory.appending("target.json")
			try await ByteBuffer(string: String(repeating: "invalid", count: 1_000)).write(
				toFileAt: target,
				options: .newFile(replaceExisting: false, permissions: .ownerReadWrite),
				fileSystem: fileSystem
			)
			let link = directory.appending("keys.json")
			try await fileSystem.createSymbolicLink(at: link, withDestination: "target.json")
			let state = try await KeyFile.load(at: link.string, badFormat: .overwrite)
			let restored = try await KeyFile.load(at: target.string)
			#expect(state.nodeKey.importKey().publicKey == restored.nodeKey.importKey().publicKey)
			let linkInfo = try await fileSystem.info(forFileAt: link, infoAboutSymbolicLink: true)
			#expect(linkInfo?.type == .symlink)
			let targetInfo = try await fileSystem.info(forFileAt: target)
			#expect(targetInfo?.permissions == .ownerReadWrite)
		}
	}

	@Test("A key file others can read is refused and left untouched; an oversized one is a read error")
	func insecureOrOversized() async throws {
		try await withDirectory { directory, fileSystem in
			let path = directory.appending("keys.json")
			_ = try await KeyFile.load(at: path.string)
			let original = try await read(path, fileSystem: fileSystem)
			try await fileSystem.withFileHandle(
				forReadingAndWritingAt: path,
				options: .modifyFile(createIfNecessary: false)
			) { file in
				try await file.replacePermissions([.ownerReadWrite, .groupRead, .otherRead])
			}
			await #expect(throws: KeyFileError.insecure) { _ = try await KeyFile.load(at: path.string) }
			#expect(try await read(path, fileSystem: fileSystem) == original)
			let large = directory.appending("large.json")
			try await ByteBuffer(repeating: 0x20, count: 100 * 1024).write(
				toFileAt: large,
				options: .newFile(replaceExisting: false, permissions: .ownerReadWrite),
				fileSystem: fileSystem
			)
			await #expect(throws: KeyFileError.read) { _ = try await KeyFile.load(at: large.string) }
		}
	}

	@Test("Overwrite never replaces valid keys in an insecure file")
	func overwriteKeepsValidInsecureKeys() async throws {
		try await withDirectory { directory, fileSystem in
			let path = directory.appending("keys.json")
			_ = try await KeyFile.load(at: path.string)
			let original = try await read(path, fileSystem: fileSystem)
			try await fileSystem.withFileHandle(
				forReadingAndWritingAt: path,
				options: .modifyFile(createIfNecessary: false)
			) { file in
				try await file.replacePermissions([.ownerReadWrite, .groupRead, .otherRead])
			}
			await #expect(throws: KeyFileError.insecure) {
				_ = try await KeyFile.load(at: path.string, badFormat: .overwrite)
			}
			#expect(try await read(path, fileSystem: fileSystem) == original)
		}
	}

	@Test("Overwrite replaces a permissive file atomically with an owner-only one")
	func atomicReplacement() async throws {
		try await withDirectory { directory, fileSystem in
			let path = directory.appending("keys.json")
			try await ByteBuffer(string: "not-json").write(
				toFileAt: path,
				options: .newFile(replaceExisting: false, permissions: [.ownerReadWrite, .groupRead, .otherRead]),
				fileSystem: fileSystem
			)
			let state = try await KeyFile.load(at: path.string, badFormat: .overwrite)
			let loaded = try await KeyFile.load(at: path.string)
			#expect(state.nodeKey.importKey().publicKey == loaded.nodeKey.importKey().publicKey)
			let info = try await fileSystem.info(forFileAt: path)
			#expect(info?.permissions == .ownerReadWrite)
			let leftover = try await fileSystem.info(forFileAt: FilePath(path.string + ".tmp"))
			#expect(leftover == nil)
			let nested = directory.appending("private/keys.json")
			_ = try await KeyFile.load(at: nested.string)
			let parent = try await fileSystem.info(forFileAt: directory.appending("private"))
			#expect(
				parent.map { $0.permissions.isDisjoint(with: [.groupRead, .groupWrite, .otherRead, .otherWrite]) }
					== true
			)
		}
	}

	@Test("A failed atomic replacement keeps the existing file; NIO's replaceItem would remove it")
	func failedReplacementKeepsFile() async throws {
		try await withDirectory { directory, fileSystem in
			let missing = directory.appending("missing.tmp")
			let kept = directory.appending("kept.json")
			try await ByteBuffer(string: "old").write(toFileAt: kept, fileSystem: fileSystem)
			#expect(throws: AtomicRename.Failure.self) { try AtomicRename.replace(kept, with: missing) }
			#expect(try await read(kept, fileSystem: fileSystem) == ByteBuffer(string: "old"))
			// The reason for the exception: NIO unlinks the destination
			// before moving, so the same failure loses the file. If this starts
			// passing with the file kept, NIO's replacement became atomic.
			let lost = directory.appending("lost.json")
			try await ByteBuffer(string: "old").write(toFileAt: lost, fileSystem: fileSystem)
			await #expect(throws: (any Error).self) { try await fileSystem.replaceItem(at: lost, withItemAt: missing) }
			#expect(try await fileSystem.info(forFileAt: lost) == nil)
		}
	}

	@Test("Atomic replacement moves the new file over the old one")
	func atomicRename() async throws {
		try await withDirectory { directory, fileSystem in
			let file = directory.appending("keys.json")
			let next = directory.appending("keys.json.tmp")
			try await ByteBuffer(string: "old").write(toFileAt: file, fileSystem: fileSystem)
			try await ByteBuffer(string: "new").write(toFileAt: next, fileSystem: fileSystem)
			try AtomicRename.replace(file, with: next)
			#expect(try await read(file, fileSystem: fileSystem) == ByteBuffer(string: "new"))
			#expect(try await fileSystem.info(forFileAt: next) == nil)
		}
	}

	@Test("Cancelled loads do not create an identity file")
	func cancellation() async throws {
		try await withDirectory { directory, fileSystem in
			let path = directory.appending("cancelled/keys.json")
			let cancelled = await withTaskGroup(of: Bool.self) { group in
				group.cancelAll()
				group.addTask {
					do {
						let unexpected = try await KeyFile.load(at: path.string)
						_ = consume unexpected
						return false
					} catch {
						return (error as? KeyFileError) == .cancelled
					}
				}
				return await group.next() == true
			}
			#expect(cancelled)
			let info = try await fileSystem.info(forFileAt: path)
			#expect(info == nil)
		}
	}

	@Test("Persistence exports exactly three keys and preserves Go network-lock public bytes")
	func encoding() throws {
		let state = try fixtureState()
		let bytes = try KeyFile.encode(state)
		let json = String(decoding: bytes, as: UTF8.self)
		#expect(json.contains("\"key_state\""))
		#expect(json.contains("\"machine_key\""))
		#expect(json.contains("\"network_lock_key\""))
		#expect(json.contains("\"node_key\""))
		#expect(!json.contains("disco"))
		#expect(!json.contains("auth"))
		let restored = try KeyFile.decode(bytes.span)
		#expect(restored.machineKey.text == state.machineKey.text)
		#expect(restored.nodeKey.text == state.nodeKey.text)
		#expect(restored.networkLockKey.text == state.networkLockKey.text)
		#expect(state.debugDescription == "PersistState([redacted])")
		#expect(state.networkLockKey.debugDescription.contains("[redacted]"))
		#expect(!state.networkLockKey.debugDescription.contains(String(repeating: "ab", count: 32)))
	}

	@Test("Reject missing, null, wrong-type and malformed keys; ignore unknown fields")
	func decoding() throws {
		let state = try fixtureState()
		let valid = try String(decoding: KeyFile.encode(state), as: UTF8.self)
		let invalid = [
			"", "{}", "null", "[]", "{\"key_state\":null}", "{\"key_state\":{}}",
			valid.replacing("\"node_key\"", with: "\"missing_key\""),
			valid.replacing("privkey:", with: "nodekey:"),
			valid.replacing("nlpriv:", with: "invalid:"),
			valid.replacing(
				String(repeating: "ab", count: 32) + String(repeating: "cd", count: 32),
				with: "ab"
			),
			valid + " trailing",
			valid.replacing("\"key_state\":", with: "\"key_state\":{},\"key_state\":"),
			valid.replacing("\"node_key\":", with: "\"node_key\":null,\"node_key\":"),
			valid.replacing("privkey:", with: "privkey\\u003a"),
			String(valid.dropLast()) + ",}",
		]
		for text in invalid {
			do {
				let unexpected = try KeyFile.decode(Array(text.utf8).span)
				_ = consume unexpected
				Issue.record("Malformed synthetic key file unexpectedly decoded")
			} catch {
				#expect(error == .read)
			}
		}
		let extra = "{\"ignored\":[1,true,{\"anything\":null}]," + valid.dropFirst()
		let loaded = try KeyFile.decode(Array(extra.utf8).span)
		#expect(loaded.nodeKey.text == state.nodeKey.text)
	}

	private func fixtureState() throws -> PersistState {
		try PersistState(
			machineKey: Export<MachineKeyPair>(text: "privkey:" + String(repeating: "12", count: 32)),
			networkLockKey: Export<NetworkLockKeyPair>(
				text: "nlpriv:" + String(repeating: "ab", count: 32) + String(repeating: "cd", count: 32)
			),
			nodeKey: Export<NodeKeyPair>(text: "privkey:" + String(repeating: "34", count: 32))
		)
	}

	private func read(
		_ path: FilePath,
		fileSystem: FileSystem
	) async throws -> ByteBuffer {
		try await ByteBuffer(
			contentsOf: path,
			maximumSizeAllowed: .mebibytes(1),
			fileSystem: fileSystem
		)
	}

	private func withDirectory(_ body: @Sendable (FilePath, FileSystem) async throws -> Void) async throws {
		try await withFileSystem(numberOfThreads: 1) { fileSystem in
			let path = try await fileSystem.createTemporaryDirectory(
				template: FilePath(".build/key-file-tests.XXXXXX")
			)
			do {
				try await body(path, fileSystem)
			} catch {
				try await fileSystem.removeItem(at: path, strategy: .sequential)
				throw error
			}
			try await fileSystem.removeItem(at: path, strategy: .sequential)
		}
	}
}
