// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import PlatformFoundation
import Synchronization
import Testing

@testable import Control
@testable import ControlNative
@testable import TailnetLock
@testable import Tailscale

@Suite("The node's stored Tailnet Lock")
struct NodeLockTests {
	/// A control server whose lock is a single update.
	private final class Server: LockControl {
		let genesis: AUM
		let secret: Mutex<[UInt8]> = Mutex([])
		let bootstraps = Mutex(0)
		/// Holds the first bootstrap until it ends, when a test sets it.
		let gate: AsyncStream<Void>?

		init(gate: AsyncStream<Void>? = nil) throws {
			self.gate = gate
			let key = NetworkLockPrivateKey()
			let bytes = key.publicKey.copyBytes()
			let publicKey = (0..<32).map { bytes[$0] }
			var update = AUM(
				kind: .checkpoint,
				state: LockState(
					disablementValues: [LockState.disablementValue(for: [1])],
					keys: [LockKey(votes: 1, publicKey: publicKey)]
				)
			)
			let signature = try key.signature(for: update.signatureDigest.bytes)
			update.signatures = [AUM.Signature(keyID: publicKey, signature: signature)]
			genesis = update
		}

		func bootstrap(head: AUMHash?) async throws(LockSyncError) -> LockBootstrap {
			bootstraps.withLock { $0 += 1 }
			if let gate { for await _ in gate {} }
			return LockBootstrap(genesis: genesis.serialized(), disablementSecret: secret.withLock { $0 })
		}

		func exchange(_ offer: LockOffer) async throws(LockSyncError) -> (offer: LockOffer, missing: [[UInt8]]) {
			(offer, [])
		}

		func send(
			_ updates: [AUM],
			head: AUMHash
		) async throws(LockSyncError) -> AUMHash { head }

		/// A map with one unsigned peer.
		func map(isLocked: Bool = true) -> NetmapSnapshot {
			var node = Control::Node()
			node.id = 1
			node.capabilities = [NodeCapability.tailnetLock.name]
			var peer = Control::Node()
			peer.id = 2
			peer.stableId = "n2"
			peer.name = "peer.example.ts.net."
			peer.key = NodeKeyPair().publicKey
			var snapshot = NetmapSnapshot(node: node)
			snapshot.peers = [2: peer]
			var info = TKAInfo()
			if isLocked { info.head = genesis.hash.description } else { info.disabled = true }
			snapshot.tailnetLock = info
			return snapshot
		}
	}

	private let login = NetworkLockPrivateKey().publicKey

	private func withPath(_ body: (String) async throws -> Void) async throws {
		let directory = FileManager.default.temporaryDirectory.appending(path: "node-lock-\(UUID().uuidString)")
		try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
		defer {
			do { try FileManager.default.removeItem(at: directory) } catch { Issue.record(error) }
		}
		try await body(NodeLock.path(beside: directory.appending(path: "identity.json").path))
	}

	private func exists(_ path: String) -> Bool { FileManager.default.fileExists(atPath: path) }

	@Test("The lock is stored privately, enforced after a restart, and removed when it is turned off")
	func storage() async throws {
		let server = try Server()
		let head = server.genesis.hash.description
		try await withPath { path in
			let lock = NodeLock()
			#expect(try await lock.open(at: path, for: login) == "")
			let result = await lock.apply(server.map(), control: server, now: 0)
			#expect(result.head == head && result.issue == nil && result.snapshot.peers.isEmpty)
			let status = try #require(result.status)
			#expect(status.isEnforced && status.isLockedOut && status.head == head)
			#expect(status.droppedPeers.map(\.stableID) == ["n2"])
			#expect(status.droppedPeers.map(\.reason) == [.missingSignature])

			// Loading also requires that only the owner can read the file.
			let restarted = NodeLock()
			#expect(try await restarted.open(at: path, for: login) == head)
			server.secret.withLock { $0 = [2] }
			let refused = await restarted.apply(server.map(isLocked: false), control: server, now: 0)
			#expect(refused.status?.isEnforced == true && exists(path))
			server.secret.withLock { $0 = [1] }
			let unlocked = await restarted.apply(server.map(isLocked: false), control: server, now: 0)
			#expect(unlocked.status == nil && unlocked.head == "" && unlocked.snapshot.peers.count == 1)
			#expect(!exists(path))
		}
	}

	@Test("Another login does not inherit the stored lock")
	func otherLogin() async throws {
		let server = try Server()
		try await withPath { path in
			let lock = NodeLock()
			_ = try await lock.open(at: path, for: login)
			_ = await lock.apply(server.map(), control: server, now: 0)
			#expect(try await lock.open(at: path, for: NetworkLockPrivateKey().publicKey) == "")
		}
	}

	@Test("A damaged or exposed file stops the node instead of accepting unsigned peers")
	func damaged() async throws {
		let server = try Server()
		try await withPath { path in
			let lock = NodeLock()
			_ = try await lock.open(at: path, for: login)
			_ = await lock.apply(server.map(), control: server, now: 0)
			try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)
			await #expect(throws: NodeError.tailnetLockUnreadable) { try await NodeLock().open(at: path, for: login) }
			try Data([1, 2, 3]).write(to: URL(filePath: path))
			try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
			await #expect(throws: NodeError.tailnetLockUnreadable) { try await NodeLock().open(at: path, for: login) }

			// A readable record whose login is damaged: null in place of 32 bytes.
			var store = LockStore()
			try await store.synchronize(isLocked: true, head: server.genesis.hash, with: server, now: 0)
			let record = try #require(try store.serialized(for: login)).dropLast(34) + [0xf6]
			try Data(record).write(to: URL(filePath: path))
			await #expect(throws: NodeError.tailnetLockUnreadable) { try await NodeLock().open(at: path, for: login) }
		}
	}

	@Test("A lock too large to read back leaves the previous file; a later save succeeds")
	func oversizedSave() async throws {
		let (server, larger) = (try Server(), try Server())
		try await withPath { path in
			let first = NodeLock()
			_ = try await first.open(at: path, for: login)
			_ = await first.apply(server.map(), control: server, now: 0)
			let saved = try Data(contentsOf: URL(filePath: path))

			// The same file is exactly at one lock's limit and one byte over another's.
			var limits = LockStore.Limits()
			limits.bytes = saved.count
			#expect(try await NodeLock(limits: limits).open(at: path, for: login) == server.genesis.hash.description)
			limits.bytes -= 1
			await #expect(throws: NodeError.tailnetLockUnreadable) {
				try await NodeLock(limits: limits).open(at: path, for: login)
			}

			// Another login ignores that file, then may not replace it with a larger one.
			let otherLogin = NetworkLockPrivateKey().publicKey
			var none = LockStore.Limits()
			none.updates = 0
			let second = NodeLock(limits: none)
			try FileManager.default.moveItem(atPath: path, toPath: path + ".aside")
			_ = try await second.open(at: path, for: otherLogin)
			try FileManager.default.moveItem(atPath: path + ".aside", toPath: path)
			for _ in 0..<2 {
				let refused = await second.apply(larger.map(), control: larger, now: 0)
				#expect(refused.issue == .tailnetLockNotSaved && refused.snapshot.peers.isEmpty)
			}
			#expect(try Data(contentsOf: URL(filePath: path)) == saved)
			#expect(try await NodeLock().open(at: path, for: login) == server.genesis.hash.description)
		}
	}

	@Test("A second map waits while the first one synchronizes", .timeLimit(.minutes(1)))
	func overlappingMaps() async throws {
		let (gate, opened) = AsyncStream<Void>.makeStream()
		let server = try Server(gate: gate)
		let lock = NodeLock()
		_ = try await lock.open(at: nil, for: login)
		let heads = Mutex<[String]>([])
		// The runtime's delivery path: control's reader and the expiry timer share it.
		let receiver = ControlLifecycleReceiver(unixTime: { .zero }) { update in
			let result = await lock.apply(update.snapshot, control: server, now: 0)
			#expect(result.snapshot.peers.isEmpty)
			heads.withLock { $0.append(result.head) }
			return true
		}
		await withTaskGroup(of: Bool.self) { group in
			group.addTask { await receiver.receive(MapResponse(), server.map()) }
			while server.bootstraps.withLock({ $0 }) == 0 { await Task.yield() }
			group.addTask { await receiver.receive(MapResponse(), server.map()) }
			while await receiver.waiting.isEmpty { await Task.yield() }
			#expect(heads.withLock { $0.isEmpty })
			opened.finish()
			while let accepted = await group.next() { #expect(accepted) }
		}
		// Overlapping calls would each have started without a lock.
		#expect(server.bootstraps.withLock { $0 } == 1)
		#expect(heads.withLock { $0 } == Array(repeating: server.genesis.hash.description, count: 2))
	}

	@Test("A failed save is reported, the lock still applies, and the next map saves again")
	func failedSave() async throws {
		let server = try Server()
		try await withPath { path in
			let lock = NodeLock()
			_ = try await lock.open(at: path, for: login)
			// A directory with content cannot be replaced by the file.
			try FileManager.default.createDirectory(atPath: path + "/inside", withIntermediateDirectories: true)
			let failed = await lock.apply(server.map(), control: server, now: 0)
			#expect(failed.issue == .tailnetLockNotSaved && failed.snapshot.peers.isEmpty)
			try FileManager.default.removeItem(atPath: path)
			#expect(await lock.apply(server.map(), control: server, now: 0).issue == nil)
			#expect(exists(path))
		}
	}
}
