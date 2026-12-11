// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import PlatformFoundation
import Testing

@testable import Tailscale

@Suite("Node-key regeneration")
struct NodeIdentityRotationTests {
	@Test("Rotation keeps machine and network-lock keys, replaces the node key and saves atomically")
	func rotation() async throws {
		let directory = URL(filePath: ".build/identity-rotation-\(UUID().uuidString)", directoryHint: .isDirectory)
		try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
		defer { try? FileManager.default.removeItem(at: directory) }
		let path = directory.appending(path: "identity.json").path
		let original = try await NodeIdentity(keyFile: path)
		let rotated = original.replacingNodeKey()
		#expect(rotated.machinePublicKey == original.machinePublicKey)
		#expect(rotated.networkLockPublicKey == original.networkLockPublicKey)
		#expect(rotated.nodePublicKey != original.nodePublicKey)
		#expect(rotated.keyFile == path)
		try await KeyFile.save(rotated.state, at: path)
		let reloaded = try await NodeIdentity(keyFile: path)
		#expect(reloaded.nodePublicKey == rotated.nodePublicKey)
		#expect(reloaded.machinePublicKey == original.machinePublicKey)
		#expect(!FileManager.default.fileExists(atPath: path + ".tmp"))
	}
}
