// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformFoundation
import Tailscale
import Testing

@Suite("Public identity persistence")
struct NodeIdentityTests {
	@Test("Creation and reload preserve identity bytes without storing auth credentials")
	func reload() async throws {
		try await withDirectory { directory in
			let path = directory.appending(path: "nested/identity.json")
			let first = try await NodeIdentity(keyFile: path.path)
			#expect(first.debugDescription == "NodeIdentity([redacted])")
			let bytes = try Data(contentsOf: path)
			let node = try TailscaleNode(identity: first, authKey: "synthetic-registration-credential")
			await node.shutdown()
			let second = try await NodeIdentity(keyFile: path.path, badFormat: .overwrite)
			let restarted = try TailscaleNode(identity: second)
			await restarted.shutdown()
			#expect(try Data(contentsOf: path) == bytes)
			let text = String(decoding: bytes, as: UTF8.self)
			#expect(!text.contains("synthetic-registration-credential"))
			#expect(!text.contains("disco"))
		}
	}

	@Test("A valid identity in a file others can read is refused, even with overwrite")
	func insecure() async throws {
		try await withDirectory { directory in
			let path = directory.appending(path: "identity.json")
			let created = try await NodeIdentity(keyFile: path.path)
			_ = consume created
			let original = try Data(contentsOf: path)
			try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path.path)
			for policy in [BadFormatBehavior.error, .overwrite] {
				await #expect(throws: NodeError.identityInsecure) {
					let identity = try await NodeIdentity(keyFile: path.path, badFormat: policy)
					_ = consume identity
				}
			}
			#expect(try Data(contentsOf: path) == original)
		}
	}

	@Test("Malformed files are preserved by default and replaced only by explicit policy")
	func malformed() async throws {
		try await withDirectory { directory in
			let path = directory.appending(path: "identity.json")
			let original = Data("malformed-synthetic-secret".utf8)
			try original.write(to: path)
			// Owner-only, so the contents rather than the mode are what is refused.
			try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
			do throws(NodeError) {
				let identity = try await NodeIdentity(keyFile: path.path)
				_ = consume identity
				Issue.record("Malformed identity was accepted")
			} catch {
				#expect(error == .identityRead)
				#expect(!String(describing: error).contains("synthetic-secret"))
			}
			#expect(try Data(contentsOf: path) == original)
			let replacement = try await NodeIdentity(keyFile: path.path, badFormat: .overwrite)
			_ = consume replacement
			#expect(try Data(contentsOf: path) != original)
			let restored = try await NodeIdentity(keyFile: path.path)
			_ = consume restored
		}
	}

	@Test("A replaced login keeps the machine key, renews the others and saves them before returning")
	func replacedLogin() async throws {
		try await withDirectory { directory in
			let path = directory.appending(path: "identity.json")
			let original = try await NodeIdentity(keyFile: path.path)
			let machine = original.machinePublicKey
			let node = original.nodePublicKey
			let networkLock = original.networkLockPublicKey
			let replaced = try await original.replacingLogin()
			#expect(replaced.machinePublicKey == machine)
			#expect(replaced.nodePublicKey != node)
			#expect(replaced.networkLockPublicKey != networkLock)
			// A relaunch loads the replacement, never the old login.
			let reloaded = try await NodeIdentity(keyFile: path.path)
			#expect(reloaded.machinePublicKey == machine)
			#expect(reloaded.nodePublicKey == replaced.nodePublicKey)
			#expect(reloaded.networkLockPublicKey == replaced.networkLockPublicKey)
			let mode = try FileManager.default.attributesOfItem(atPath: path.path)[.posixPermissions] as? Int
			#expect(mode == 0o600)
		}
	}

	@Test("An in-memory identity's replaced login writes nothing and exports the new keys")
	func replacedLoginInMemory() async throws {
		let original = NodeIdentity()
		let machine = original.machinePublicKey
		let node = original.nodePublicKey
		let replaced = try await original.replacingLogin()
		#expect(replaced.machinePublicKey == machine)
		#expect(replaced.nodePublicKey != node)
		// Swift 6.4.3 and 6.4.4 leak the temporary array of `NodeIdentity(serialized: try
		// replaced.export().span)` on the throw path and crash (OSSACompleteLifetime).
		let bytes = try replaced.export()
		let restored = try NodeIdentity(serialized: bytes.span)
		#expect(restored.nodePublicKey == replaced.nodePublicKey)
		#expect(restored.machinePublicKey == machine)
	}

	@Test("A replaced login that cannot be saved throws and leaves the key file unchanged")
	func replacedLoginWriteFailure() async throws {
		try await withDirectory { directory in
			let folder = directory.appending(path: "locked", directoryHint: .isDirectory)
			let path = folder.appending(path: "identity.json")
			let original = try await NodeIdentity(keyFile: path.path)
			let bytes = try Data(contentsOf: path)
			try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
			defer {
				try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
			}
			do throws(NodeError) {
				let replaced = try await original.replacingLogin()
				_ = consume replaced
				Issue.record("Saving into a read-only directory succeeded")
			} catch {
				#expect(error == .identityWrite)
			}
			#expect(try Data(contentsOf: path) == bytes)
		}
	}

	@Test("An already-cancelled identity load does not create a file")
	func cancelledLoad() async throws {
		try await withDirectory { directory in
			let path = directory.appending(path: "cancelled.json")
			await withTaskGroup(of: Void.self) { group in
				group.cancelAll()
				group.addTask {
					do throws(NodeError) {
						let identity = try await NodeIdentity(keyFile: path.path)
						_ = consume identity
						Issue.record("Cancelled load succeeded")
					} catch {
						#expect(error == .cancelled)
					}
				}
			}
			#expect(!FileManager.default.fileExists(atPath: path.path))
		}
	}

	private func withDirectory(
		body: @Sendable (URL) async throws -> Void
	) async throws {
		let directory = URL(filePath: ".build/public-identity-\(UUID().uuidString)", directoryHint: .isDirectory)
		try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
		defer {
			do {
				try FileManager.default.removeItem(at: directory)
			} catch {
				// Record failed fixture cleanup without replacing the test's error.
				Issue.record(error)
			}
		}
		try await body(directory)
	}
}
